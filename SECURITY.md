# Security policy

## Reporting a vulnerability in GPUWarden

Open the [Security tab](https://github.com/gustcol/gpuwarden/security) and choose
"Report a vulnerability". Include a description and steps to reproduce. Please do
not open a public issue for a vulnerability.

You will get a first reply within 5 working days. Fixes ship as their own
release with a public advisory.

## What a release signature proves

Releases are signed with cosign in GitHub Actions, as
[docs/RELEASING.md](docs/RELEASING.md) describes. A valid signature shows that
this repository's release workflow signed the files in a run for that tag. It
does not prove that a maintainer approved the release or that the tagged commit
was reviewed, because the tag chooses the version of the workflow that runs.
Check that the version you download is one announced on the releases page and
that its commit is on `main`.

## Vulnerabilities GPUWarden finds in other products

When a probe shows a flaw in a driver, operator or scheduler, we report it to
that vendor or project first and publish only after a fix or an agreed date.

## Using the probes

Run active probes only on clusters you operate or have written permission to
test. The `broken` modes are for an isolated lab.
