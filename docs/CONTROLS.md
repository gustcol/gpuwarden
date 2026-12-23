# Controls

`gpuwarden controls` links rules and probes to published controls, so that an
operator or an auditor can see which control a result is evidence for.

```bash
gpuwarden controls                                  # the map
gpuwarden scan --live --context my-cluster --json scan.json
gpuwarden verify --context lab --json verify.json   # lab cluster only
gpuwarden controls --results scan.json --verify verify.json
```

The command reads files and the map built into the binary. It contacts
nothing. It exits 0 when it could read the files, whatever they hold, and 2
when a file is missing, cut short or of a `schemaVersion` it does not know. Do
not use the exit code as a gate. Its text output is for people and may change
between releases.

## How to read the result

Each control gets one line of this form:

```
evidence toward SP 800-53 SC-4 for the objects scanned on 2026-12-23: 2 findings speak against it
```

The line ends in one of four ways:

| Ending | Meaning |
|---|---|
| `N findings speak against it` | A rule reported something, or a probe leaked |
| `not judged` | No mapped rule or probe ran in full |
| `nothing found in the part that ran; N of M rules and probes not fully judged` | Some ran and found nothing. Others were skipped, ran on part of their input or did not run |
| `nothing found by the mapped rules and probes` | All of them ran in full and found nothing |

Below it, `against` lists the findings, `found nothing` the rules and probes
that ran in full, and `not in full` the rest with the reason.

A scan never runs every rule. A Kubernetes scan runs no Slurm or InfiniBand
rule, so a control that has such rules stays partly or not judged. The command
reads one scan file at a time.

## Narrowed scans

A rule that found nothing in part of a cluster has not found nothing. So no
rule counts as `found nothing` when the scan was narrowed with:

- `--namespace`
- `--system-namespaces`
- `tenantNamespaces` in a config file

Platform namespaces, from `--platform-namespaces`, a config file or a
`--profile`, are read, but GPW-034 to 039, 042, 048 to 054, 056 to 066, 068 and 072 do
not count them as tenants, and nothing can check that they hold no tenant. Those
rules are then not fully judged.

GPW-009, 045 and 047 are not fully judged either. A GPU sharing config in a
declared namespace is read, and the resource names it advertises then count as a
GPU request. That can clear a finding of these rules.

A control that maps none of these rules can still end in
`nothing found by the mapped rules and probes`. AI Conformance
`secure_accelerator_access` maps GPW-009, so it cannot with any declared
platform namespace. That includes `--profile openshift`, which declares
`cert-manager`.

A tenant label or a tenant map (`--tenant-label`, `--tenant-map`) lets
several namespaces count as one tenant, on your word. GPW-035 to 038, 048, 058,
059, 065 and 068 compare tenants, so they are then not fully judged. This holds even
when nothing ended up grouped. The other rules are not affected.

A probe that passed on another platform than the scan's is not fully judged
either, such as an `openshift` or docker host run next to a `kubernetes` scan. A
leak still counts. With a Slurm scan the difference is only noted.

The same goes for a Kubernetes report that does not record `--namespace`, such
as one written by release 0.1.0, and for a report whose rules do not say which
check they ran. Findings still count against a control in all of these cases.
The system namespaces that a live scan skips by default are only noted.

## Limits

- The result is evidence for the objects and nodes that were looked at, on that
  day. It is not a statement about the whole control. Most of each control is
  about policy, people and process, which no scan sees.
- The map is our reading of each control. NIST, the CNCF and the Kubernetes
  project have not reviewed it.
- A rule that ran and found nothing may have had nothing to look at. A cluster
  with no webhook gives no webhook finding.
- The command trusts the files you give it. They are not signed.
- Probes run their own pods in lab namespaces. They test how the platform
  isolates those pods, not your workloads. The command cannot tell whether the
  verify run and the scan were on the same cluster.
- The map is written for the built-in rules. A scan made with `--rules` shows
  a built-in id that ran another check as not judged.
- `correlate`, `anomaly`, `node-check` and `attest` are not in the map.
- A rule that the map does not name is listed as unmapped, with its findings.

## Sources

| Source | What was read |
|---|---|
| [NIST SP 800-234](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-234.pdf), HPC security overlay, final, May 2026 | The PDF. SC-4 and AC-2 guidance for the Computing Zone |
| [NIST SP 800-53 Rev 5](https://doi.org/10.6028/NIST.SP.800-53r5), release 5.2.0 | NIST's [OSCAL catalog](https://github.com/usnistgov/oscal-content/blob/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json) |
| [Kubernetes AI Conformance 1.37](https://github.com/kubernetes-sigs/ai-conformance/blob/c36274a921e73a8f7cef968703fc1a779fafc937/conformance-versions/KubernetesAIConformance-1.37.yaml) | Requirement list, KARs and test code |

SP 800-234 is an overlay on the moderate baseline. It says that an HPC system
with several tenants may need its own overlay, so do not read it as a
multi-tenant standard. SP 800-53 says that SC-4 does not cover covert channels
or data remanence.

Other frameworks are left out on purpose. A mapping belongs here only after
someone has read the official text.

## The map

`gpuwarden controls` prints every entry with why the result bears on the
control and what it leaves open. The data is
[`pkg/controls/map.yaml`](../pkg/controls/map.yaml).

| Control | Rules and probes |
|---|---|
| SP 800-234 SC-4, accelerators | B1, GPW-105 |
| SP 800-234 AC-2, assigned nodes | GPW-108, GPW-112 |
| SP 800-53 AC-3, access enforcement | B5, GPW-008, 009, 046, 047, 053, 066, 100, 114 |
| SP 800-53 AC-4(21), separation of flows | B4, B6, GPW-003, 014, 058, 059, 060, 067, 201 |
| SP 800-53 AC-6, least privilege | GPW-004, 005, 012, 013, 021, 042, 051, 054, 055 |
| SP 800-53 CM-6, configuration settings | GPW-015, 016, 022, 023, 024, 028, 030, 031, 032, 039, 069, 070, 071, 101, 102, 109, 111 |
| SP 800-53 SC-4, shared resources | B1, B2, B3, GPW-001, 006, 007, 035, 036, 048, 065, 068, 072, 103, 107, 110 |
| SP 800-53 SC-7(21), isolation of components | B4, GPW-010, 043, 044, 061, 201, 202 |
| SP 800-53 SC-39, process isolation | GPW-001, 002, 004, 005, 015, 018, 101 |
| SP 800-53 SI-2, flaw remediation | GPW-056, 113 |
| AI Conformance `secure_accelerator_access` | B5, B1, GPW-008, 009, 046 |

## Kubernetes AI Conformance

The upstream test is the one that counts. Only the conformance suite and the
CNCF review give a certification. What GPUWarden shows is extra evidence that a
platform can attach next to it.

The 1.37 list has the requirement `secure_accelerator_access` (MUST). Its
[test plan](https://github.com/kubernetes-sigs/ai-conformance/blob/c36274a921e73a8f7cef968703fc1a779fafc937/kars/0049-secure-accelerator-access/README.md)
has two steps, and the
[upstream test](https://github.com/kubernetes-sigs/ai-conformance/blob/c36274a921e73a8f7cef968703fc1a779fafc937/test/ai_conformance_test.go),
`TestSecureAcceleratorAccess`, checks that a pod with a request sees its
device, that a pod without a request sees none, and that a second container
without a request in the same pod sees none.

- **B5, the unrequested GPU probe**, relates to the first step: a pod without a
  request must find no accelerator. B5 also tries `NVIDIA_VISIBLE_DEVICES=all`
  and the NVIDIA runtime class. It does not check that a pod with a request
  sees only its own devices.
- **B1, the GPU memory probe**, relates to the reason the requirement gives,
  reading another tenant's data from GPU memory. It is not the second step of
  the plan: that step asks two running pods, each with a device, to be kept
  apart. B1 looks at what is left after the first pod has ended.

`gpu_sharing` (SHOULD) is about offering a way to share GPUs. Its
[KAR](https://github.com/kubernetes-sigs/ai-conformance/blob/c36274a921e73a8f7cef968703fc1a779fafc937/kars/0003-gpu-sharing/README.md)
mentions safe sharing between users, but the requirement text asks for no
isolation test and no probe is mapped to it. B1 does not test time slicing or
MPS. Nothing in GPUWarden is mapped to `workload_sandboxing`.

The same checklist, with a different placeholder for the logo URL, is in
[cncf/k8s-ai-conformance](https://github.com/cncf/k8s-ai-conformance/blob/77332637cd5f1ac7b3513e20746ab93e61bbaecb/docs/AIConformance-1.37.yaml).
