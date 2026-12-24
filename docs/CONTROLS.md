# Controls

`gpuwarden controls` links rules and probes to published controls, so that an
operator or an auditor can see which control a result is evidence for.

```bash
gpuwarden controls                                  # the map
gpuwarden controls --framework nis2,c5              # other frameworks
gpuwarden scan --live --context my-cluster --json scan.json
gpuwarden verify --context lab --json verify.json   # lab cluster only
gpuwarden controls --results scan.json --verify verify.json
```

The command reads files and the map built into the binary. It contacts
nothing. It exits 0 when it could read the files, whatever they hold, and 2
when a file is missing, cut short or of a `schemaVersion` it does not know. Do
not use the exit code as a gate. Its text output is for people and may change
between releases.

## Frameworks

`--framework` takes a comma list and may be repeated:

| Name | Shows |
|---|---|
| `nist` | SP 800-234 and SP 800-53 |
| `ai-conformance` | Kubernetes AI Conformance |
| `nis2` | Points of the Annex to Implementing Regulation (EU) 2024/2690 |
| `c5` | Criteria of BSI C5:2026 |
| `iso27001` | The SP 800-53 controls, each with the ISO/IEC 27001:2022 identifiers NIST's crosswalk lists |
| `all` | Everything above |

Without the flag you get `nist,ai-conformance`, the same output as before the
other frameworks were added. The list of rules that are not in the map follows
your choice.

The rules for a result are the same in every framework. No control gets the best
ending from a narrowed scan, and one that maps a probe needs that probe from a
matching platform.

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
- The map is our reading of each control. NIST, the CNCF, the Kubernetes
  project, the BSI and the European Commission have not reviewed it.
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
- Rules on shared storage are treated alike. GPW-068 and 072, which show that
  tenants share files, are on SC-4 and C5 OPS-31. GPW-069 to 071 and the NFS
  export rules GPW-073 to 077 are settings, so they are on CM-6, NIS2 6.3 and
  C5 OPS-26. An export list names no tenants, so it is not evidence on SC-4.
- AC-6 maps GPW-073, which reads an NFS export list. A Kubernetes scan does
  not run it, so for AC-6 such a scan can at best end in
  `nothing found in the part that ran`.

## Sources

| Source | What was read |
|---|---|
| [NIST SP 800-234](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-234.pdf), HPC security overlay, final, May 2026 | The PDF. SC-4 and AC-2 guidance for the Computing Zone |
| [NIST SP 800-53 Rev 5](https://doi.org/10.6028/NIST.SP.800-53r5), release 5.2.0 | NIST's [OSCAL catalog](https://github.com/usnistgov/oscal-content/blob/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json) |
| [Regulation (EU) 2024/2690](http://data.europa.eu/eli/reg_impl/2024/2690/oj), 17 October 2024, OJ L 18.10.2024 | Articles 1 and 2 and the Annex points, [from the Publications Office](http://publications.europa.eu/resource/celex/32024R2690), read 2026-12-23 |
| [BSI C5:2026](https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Informationen-und-Empfehlungen/Empfehlungen-nach-Angriffszielen/Cloud-Computing/Kriterienkatalog-C5/C5_2025/C5_2025_node.html) | The machine-readable catalog, version 1.0.2, first published 07.04.2026, read 2026-12-23 |
| [NIST OLIR 155](https://csrc.nist.gov/projects/olir/informative-reference-catalog/details?referenceId=155), 800-53-Rev5-to-ISO 27001-2022, version 1.0.0, posted 2023-11-13 | The [crosswalk file](https://csrc.nist.gov/csrc/media/Projects/olir/documents/submissions/sp800-53r5-to-iso-27001-mapping-2022-OLIR-2023-10-12-UPDATED.xlsx), read 2026-12-23 |
| [Kubernetes AI Conformance 1.37](https://github.com/kubernetes-sigs/ai-conformance/blob/c36274a921e73a8f7cef968703fc1a779fafc937/conformance-versions/KubernetesAIConformance-1.37.yaml) | Requirement list, KARs and test code |

SP 800-234 is an overlay on the moderate baseline. It says that an HPC system
with several tenants may need its own overlay, so do not read it as a
multi-tenant standard. SP 800-53 says that SC-4 does not cover covert channels
or data remanence.

## NIS2, Implementing Regulation (EU) 2024/2690

The regulation covers DNS service providers, TLD name registries, cloud
computing, data centre, content delivery network, managed service and managed
security service providers, online marketplaces, search engines, social
networking platforms and trust service providers (Article 1). A GPU cloud may be
one of them. Whether you are is a legal question, and nothing here is legal
advice.

A scan can show an auditor, with a date, what the cluster and fabric settings
were on network separation between tenants (6.8.1, 6.8.2(e), 6.7.2), which
bears on 6.8 where your risk assessment makes tenant networks zones, on some
secure configurations (6.3) and on some broad access rights (11.2, 11.3). The
probes add whether one lab tenant could reach another.

It cannot show that segmentation follows your risk assessment, which 6.8.1
depends on, or any policy, document, register, review, log or approval the
points ask for. The Annex names no GPUs or shared accelerators, so the GPU
memory, shared memory and scratch probes (B1, B2, B3) are not mapped to it.
Privileged pods are not mapped to 11.3, which is about accounts.

## BSI C5:2026

A scan can show an auditor point-in-time evidence on separating customer data on
shared hardware (OPS-31) and customer traffic on shared networks (COS-06), on
some paths toward administration networks (COS-05), and on container limits,
hardening settings and privileged rights (OPS-35, OPS-26, IAM-06).

A C5 report is an auditor's judgment on design and operation over a period. One
scan cannot stand for a period. It sees no risk assessment, policy, log or
incident handling. Most of OPS-35 is the life cycle of containers, which a scan
does not see. IAM-06 is about the provider's own people and accounts, not
tenants. The additional COS-06 criterion on encryption is not looked at. Only
C5 identifiers are used. Titles and descriptions are our own, and the BSI has
not reviewed them.

C5:2026 is (c) Federal Office for Information Security (BSI) 2026, licensed
[CC BY-ND 4.0](https://creativecommons.org/licenses/by-nd/4.0/).

## ISO/IEC 27001:2022

`--framework iso27001` maps nothing itself. Under each SP 800-53 control it
repeats what NIST's crosswalk lists, identifiers only. We have not read the ISO
standard, and related controls are not equivalent controls. NIST says not to
assume equivalency from mapping tables.

A scan can show an auditor which SP 800-53 evidence NIST relates to an
identifier. It cannot show that the evidence fits the ISO control, or that the
control is in your Statement of Applicability.

NIST lists no identifier for SC-4, SC-39, SC-7(21) or AC-4(21), which carry
most of what this tool checks about tenant isolation. It lists some for the base
controls AC-4 and SC-7. We do not carry those over to the enhancements. The
crosswalk was made for SP 800-53 Rev 5.1.1, and the map here was read in 5.2.0.

## Left out

| Framework | Why |
|---|---|
| SOC 2 | Not mapped. The download page for the criteria asks for an account, and we have not read them |
| PCI DSS | Not mapped. We have not read it |
| CSA CCM | Not mapped. We have not cleared its terms of use for this |
| DORA | Not mapped yet |
| EU AI Act | Not mapped |
| ISO/IEC 27017 | Not read and not mapped |

A mapping belongs here only after someone has read the official text.

## The map

`gpuwarden controls` prints every entry with why the result bears on the
control and what it leaves open. The data is
[`pkg/controls/map.yaml`](../pkg/controls/map.yaml).

| Control | Rules and probes |
|---|---|
| SP 800-234 SC-4, accelerators | B1, GPW-105 |
| SP 800-234 AC-2, assigned nodes | GPW-108, GPW-112 |
| SP 800-53 AC-3, access enforcement | B5, GPW-008, 009, 046, 047, 053, 066, 100, 114, 074, 075, 076, 077 |
| SP 800-53 AC-4(21), separation of flows | B4, B6, GPW-003, 014, 058, 059, 060, 067, 201 |
| SP 800-53 AC-6, least privilege | GPW-004, 005, 012, 013, 021, 042, 051, 054, 055, 070, 073 |
| SP 800-53 CM-6, configuration settings | GPW-015, 016, 022, 023, 024, 028, 030, 031, 032, 039, 069, 070, 071, 073, 074, 075, 076, 077, 101, 102, 109, 111, 115, 116 |
| SP 800-53 SC-4, shared resources | B1, B2, B3, GPW-001, 006, 007, 035, 036, 048, 065, 068, 072, 103, 107, 110, 117, 118, 119 |
| SP 800-53 SC-7(21), isolation of components | B4, GPW-010, 043, 044, 061, 201, 202 |
| SP 800-53 SC-39, process isolation | GPW-001, 002, 004, 005, 015, 018, 101 |
| SP 800-53 SI-2, flaw remediation | GPW-056, 113 |
| AI Conformance `secure_accelerator_access` | B5, B1, GPW-008, 009, 046 |
| NIS2 Annex 6.8.1 | B4, GPW-010, 043, 044, 058, 059, 201 |
| NIS2 Annex 6.8.2(e) | B4, GPW-003, 010, 014, 043, 044, 061, 201, 202 |
| NIS2 Annex 6.7.2 | B4, B6, GPW-010, 043, 044, 058, 059, 060, 061, 067, 201 |
| NIS2 Annex 6.3 | GPW-015, 016, 022, 023, 024, 028, 030, 031, 032, 039, 069, 070, 071, 073, 074, 075, 076, 077, 101, 102, 109, 111, 115, 116 |
| NIS2 Annex 11.2 | GPW-021, 042, 054, 055, 112 |
| NIS2 Annex 11.3 | GPW-021, 042, 051 |
| BSI C5:2026 OPS-31 | B1, B2, B3, GPW-001, 006, 007, 035, 036, 048, 065, 068, 072, 103, 107, 110, 117, 118, 119 |
| BSI C5:2026 COS-06 | B4, GPW-003, 010, 014, 043, 044, 058, 059, 060, 061, 201, 202 |
| BSI C5:2026 COS-05 | GPW-003, 010, 044, 202 |
| BSI C5:2026 OPS-35 | GPW-001, 002, 004, 005, 015, 016, 018 |
| BSI C5:2026 OPS-26 | GPW-022, 023, 024, 028, 030, 031, 032, 039, 069, 070, 071, 073, 074, 075, 076, 077, 101, 102, 109, 111, 115, 116 |
| BSI C5:2026 IAM-06 | GPW-021 |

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
