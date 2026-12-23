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

## What the scanner trusts

- A live scan trusts what the API server returns about the platform, such as the
  status of the GPU operator's ClusterPolicy. Tenants cannot write it. The one
  weaker proof is in [docs/LAB.md](docs/LAB.md), section 3.
- A `--dir` scan does not trust the files, since they may come from the person
  whose change is being checked. A file cannot make a namespace a system
  namespace or choose the platform, and claims about the cluster (SCCs, pod
  status, batch queues) remove no finding. What could not be read makes the scan
  exit 3.
- Objects that are the control itself do count in a `--dir` scan: a
  ResourceQuota, a NetworkPolicy, a ServiceAccount that turns off its token. The
  scan takes them as applied. A Cilium policy is not evaluated and turns GPW-010
  for its namespace into a note.
- Grants to service accounts in `kube-system` are taken as the platform's own and
  are not reported, not even cluster-admin. On OpenShift, or with `--platform
  openshift`, the same goes for `openshift` and `openshift-*`. Review changes that
  add such a grant.
- A document with neither `kind` nor `apiVersion` is ignored, with a note. A
  Kustomize patch or a Helm values file can be one, so scan rendered output.
- Files without a manifest extension, and pod templates in kinds the scanner does
  not know, are not checked. [docs/GUIDE.md](docs/GUIDE.md) lists them.
- Flags, `--config` and `--rules` are trusted. If a pull request can change the
  config, the rules or the command line your pipeline uses, it can weaken the
  scan. Keep those under review, or take them from the main branch.

A manifest that gets around this in a way not listed here is a vulnerability. Please report it as above.
