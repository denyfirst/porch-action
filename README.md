# Porch check

A GitHub Action that checks your own domain with [Porch](https://github.com/denyfirst/porch)
and fails the job when it finds something weak or insecure: TLS and
certificates, the website, mail and DNS.

It runs `porch-scan` from a signed Porch release, and checks that signature
against a key carried in this repository before anything in the release
runs. Nothing is sent to denyfirst.

```yaml
name: Porch

on:
  schedule:
    - cron: '17 6 * * 1'
  workflow_dispatch:

permissions: {}

jobs:
  porch:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - uses: denyfirst/porch-action@<full commit SHA>
        with:
          domain: example.com
          secret: ${{ secrets.PORCH_VERIFICATION_SECRET }}
          fail-on: weak
```

A failed run is the alert. GitHub sends it according to your notification
settings; for a scheduled workflow, it goes to whoever last changed the
schedule.

## Setting up

Porch checks only a domain that has shown it is yours, by a TXT record derived
from a secret. The action needs that secret, and the domain has to publish
the record.

1. **Make a secret for this repository only**, on your own machine, with a
   `porch-scan` you have [verified](https://github.com/denyfirst/porch/blob/main/docs/verify.md):

   ```sh
   umask 077
   porch-scan -verification-secret-file porch-action.secret -verification-token example.com
   ```

   The first run makes the secret in that file. Each run prints the TXT
   record for the domain named.

   Do not reuse the secret of a Porch installation or of your own
   `porch-scan`. A separate one can be replaced here without touching them.

2. **Publish the record** at your DNS provider. A record at `example.com`
   also covers `www.example.com` and every other name under it. The record is
   safe to show: copied to another domain, it is the wrong value.

3. **Store the secret** in the repository: *Settings → Secrets and
   variables → Actions → New repository secret*, named
   `PORCH_VERIFICATION_SECRET`, with the file's contents as the value. Then
   put the file in your password manager or delete it. GitHub never shows a
   stored secret again; a new secret and a new record replace it at any time.

Who can read the secret: anyone who can change this repository's workflows.
Workflows that run for pull requests from forks are not given it, and
`pull_request_target` should never be used with this action. With the
secret, somebody can run Porch's checks against your domain and nothing
else; to stop them, delete the record.

## Inputs

| Input | Default | |
|---|---|---|
| `domain` | | The name to check, such as `example.com`. No scheme, port or path. |
| `secret` | | The verification secret, from a repository secret. Never write it into the workflow. |
| `checks` | `tls,web,mail,dns` | Which checks to run, separated by commas. |
| `fail-on` | `insecure` | `weak` or `insecure`. The job fails at that verdict or worse. |
| `porch-version` | the release this commit was tested with | A Porch release, such as `v0.51.0`. |
| `details` | `false` | `true` prints Porch's full reports in the log. |
| `sarif` | `false` | `true` also writes the findings as files for the [Security tab](#findings-in-the-security-tab). From Porch v0.51.0 on. |

A check that could not be completed, or finished without grading anything,
is asked once more 30 seconds later, and the second answer stands: networks
drop an answer now and then, and an alarm that rings for that is one people
learn to ignore. If the second answer is the same, the job fails, whatever
`fail-on` says: a server that stops answering must not be able to turn the
check off that way. A weak or insecure verdict is never asked again.

## Outputs

`verdict` is the worst verdict found: `strong`, `weak`, `ungraded`,
`unmeasured` or `insecure`. The job summary has one line per check.

`sarif` is the directory the findings are in with `sarif: true`, and empty
where nothing was graded.

## Findings in the Security tab

With `sarif: true` the action writes each check's findings in SARIF 2.1.0, and
a second step hands them to GitHub. Each finding is an alert with its fix and
the documents it follows, and GitHub closes it once a later run no longer finds
it. Only people who can write to the repository see the alerts, where a log of
a public repository is read by anybody.

```yaml
jobs:
  porch:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    permissions:
      security-events: write
    steps:
      - id: porch
        uses: denyfirst/porch-action@<full commit SHA>
        with:
          domain: example.com
          secret: ${{ secrets.PORCH_VERIFICATION_SECRET }}
          sarif: true
      - if: always() && steps.porch.outputs.sarif != ''
        uses: github/codeql-action/upload-sarif@<full commit SHA>
        with:
          sarif_file: ${{ steps.porch.outputs.sarif }}
```

- `always()` is there because a finding fails the first step, and that is when
  there is something to upload.
- A check that did not finish or graded nothing writes no file, so its alerts
  stay open: a server that stops answering cannot close its own.
- The second step is GitHub's, not ours. A private repository needs GitHub Code
  Security for it, and `contents: read` and `actions: read` among the
  permissions.
- The files stay in the job's own temporary directory and go with it.

## What is checked before Porch runs

1. `porch-scan`, `SHA256SUMS` and `SHA256SUMS.sig` are downloaded from the
   release on GitHub, over HTTPS only, redirects included.
2. `SHA256SUMS` has to be signed by `releases@denyfirst.dev`, with the key in
   [`allowed_signers`](allowed_signers). The key comes from this action, never
   from the release: a key shipped beside the files it vouches for proves
   nothing. The signature has to be in the namespace that release is signed
   in, chosen by its version: `porch-release@denyfirst.dev` from Porch v0.46.0
   on, and `file`, which every denyfirst product used, before it.
3. `SHA256SUMS` has to name the binary exactly once, and the binary has to
   match it.
4. The binary has to say it is the release that was asked for.

If any of these fails, nothing runs and the job fails. Where releases come
from and whose signature they need is in [`config.sh`](config.sh) and
`allowed_signers`. A workflow cannot change either.

Pin the action by its full commit SHA, as above. A tag or a branch can be
moved to other code; a commit cannot. Every commit on `main` is signed.

## What it reaches and what it prints

- **GitHub**, for the release.
- **Your domain's servers and the DNS above them**, which is what Porch's
  checks read. The address they see is the runner's.
- **Nothing at denyfirst.**

The log has one verdict per check, and anything Porch wrote about why it
could not run a check, such as a record it could not find. Porch's reports
are printed only with `details: true`, because the logs of a public
repository are public, and a report names what is weak before anybody has
fixed it. Even without them, a public log says which check failed. If that
is too much, run the workflow in a private repository.

Whatever Porch prints is fenced with `::stop-commands::`, so text from a
scanned server cannot become a workflow command.

The secret is written to one file, readable by the job's user alone, in the
job's temporary directory, and the directory is removed when the step ends.
It is not printed. A secret from `secrets` is masked in the log by GitHub.

## Mail on GitHub's runners

The mail check speaks to your mail exchangers on port 25, and in our own runs
GitHub's hosted runners could not reach port 25. Porch does not grade what it
could not measure, so the mail check came back `ungraded` every time, even
where everything it could read was fine. Run the mail check on a self-hosted
runner that can reach port 25, or leave it out with `checks: tls,web,dns`.

## Runners

Linux, x64 or arm64. A self-hosted runner needs `bash`, `curl`, OpenSSH 8.1 or
later for `ssh-keygen -Y verify`, `sha256sum`, `awk` and `od`. GitHub's Ubuntu
runners have all of them.

## Testing

```sh
bash test/run.sh
bash test/action.sh
```

The first builds a fake release signed with a throwaway key and runs the
action against it: every verdict and threshold, every way a release can fail
its checks, which findings are written as files, inputs that must be refused, and
that the secret never reaches the log, the summary or the output. It needs `ssh-keygen` and no network. The
second reads `action.yml`: every input reaches `porch.sh` through the step's
environment, once, and no expression is written anywhere a value could become
part of a command.

[CI](.github/workflows/ci.yml) runs both on every pull request and every push
to `main`, with ShellCheck over the scripts, and checks that every commit in a
pull request is signed by a key in [`.github/commit-signers`](.github/commit-signers).
It uses no third-party actions.

## License

[AGPL-3.0](LICENSE). Security problems: [SECURITY.md](SECURITY.md).
