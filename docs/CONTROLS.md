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
| `secnumcloud` | Requirements of ANSSI SecNumCloud 3.2 |
| `dora` | Provisions of Articles 28 and 30 of Regulation (EU) 2022/2554 and points of Delegated Regulation (EU) 2024/1774 |
| `iso27001` | The SP 800-53 controls, each with the ISO/IEC 27001:2022 identifiers NIST's crosswalk lists |
| `fedramp20x` | The SP 800-53 controls, each with the FedRAMP 20x Key Security Indicators FedRAMP relates to it |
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
`--profile`, are read, but GPW-034 to 039, 042, 048 to 054, 056 to 066, 068, 072, 078, 079, 081, 082, 091 and 092 do
not count them as tenants, and nothing can check that they hold no tenant. Those
rules are then not fully judged.

GPW-009, 045, 047 and 081 are not fully judged either. A GPU sharing config in a
declared namespace is read, and the resource names it advertises then count as a
GPU request. That can clear a finding of these rules.

A control that maps none of these rules can still end in
`nothing found by the mapped rules and probes`. AI Conformance
`secure_accelerator_access` maps GPW-009 and 081, so it cannot with any declared
platform namespace. That includes `--profile openshift`, which declares
`cert-manager`.

A tenant label or a tenant map (`--tenant-label`, `--tenant-map`) lets
several namespaces count as one tenant, on your word. GPW-035 to 038, 048, 058,
059, 065, 068, 091 and 092 compare tenants, so they are then not fully judged. This holds even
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
  project, the BSI, the European Commission, ANSSI, the European supervisory
  authorities and FedRAMP have not reviewed it.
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
  export rules GPW-073 to 077 and the Lustre rules GPW-083 and 084 are
  settings, so they are on CM-6, NIS2 6.3 and C5 OPS-26. An export list or saved
  server settings name no tenants, so they are not evidence on SC-4.
- The SecNumCloud points about keeping customers apart leave out the NFS export
  and Lustre rules too, for the same reason. DORA 30(2)(c) is about protecting data, so it
  takes them.
- AC-6 maps GPW-073, which reads an NFS export list, and GPW-083, which reads
  saved Lustre settings. A Kubernetes scan does not run them, so for AC-6 such a scan can at best end in
  `nothing found in the part that ran`.

## Sources

| Source | What was read |
|---|---|
| [NIST SP 800-234](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-234.pdf), HPC security overlay, final, May 2026 | The PDF. SC-4 and AC-2 guidance for the Computing Zone |
| [NIST SP 800-53 Rev 5](https://doi.org/10.6028/NIST.SP.800-53r5), release 5.2.0 | NIST's [OSCAL catalog](https://github.com/usnistgov/oscal-content/blob/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json) |
| [Regulation (EU) 2024/2690](http://data.europa.eu/eli/reg_impl/2024/2690/oj), 17 October 2024, OJ L 18.10.2024 | Articles 1 and 2 and the Annex points, [from the Publications Office](http://publications.europa.eu/resource/celex/32024R2690), read 2026-12-23 |
| [BSI C5:2026](https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Informationen-und-Empfehlungen/Empfehlungen-nach-Angriffszielen/Cloud-Computing/Kriterienkatalog-C5/C5_2025/C5_2025_node.html) | The machine-readable catalog, version 1.0.2, first published 07.04.2026, read 2026-12-23 |
| [NIST OLIR 155](https://csrc.nist.gov/projects/olir/informative-reference-catalog/details?referenceId=155), 800-53-Rev5-to-ISO 27001-2022, version 1.0.0, posted 2023-11-13 | The [crosswalk file](https://csrc.nist.gov/csrc/media/Projects/olir/documents/submissions/sp800-53r5-to-iso-27001-mapping-2022-OLIR-2023-10-12-UPDATED.xlsx), read 2026-12-23 |
| [ANSSI SecNumCloud 3.2](https://cyber.gouv.fr/sites/default/files/document/secnumcloud-referentiel-exigences-v3.2.pdf), 8 March 2022 | The French PDF, read 2026-12-24 |
| [Regulation (EU) 2022/2554](http://data.europa.eu/eli/reg/2022/2554/oj), 14 December 2022, OJ L 333, 27.12.2022 | Articles 2, 28 and 30, [from the Publications Office](http://publications.europa.eu/resource/celex/32022R2554), read 2026-12-24 |
| [Delegated Regulation (EU) 2024/1774](http://data.europa.eu/eli/reg_del/2024/1774/oj), 13 March 2024, OJ L 25.6.2024 | Articles 6, 9, 10, 11, 13 and 21, [from the Publications Office](http://publications.europa.eu/resource/celex/32024R1774), read 2026-12-24 |
| [FedRAMP Consolidated Rules for 2026](https://github.com/FedRAMP/rules/blob/43e916b3ad2c2a82b1bc682df894ec10de25f195/fedramp-consolidated-rules.json), version 33, updated 2026-12-03 | The rules file at commit `43e916b3`, read 2026-12-24 |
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

## SecNumCloud 3.2

SecNumCloud is the set of requirements ANSSI uses to qualify cloud providers.
The text is French. The map uses only the requirement numbers, with titles and
descriptions of our own in English. We found no statement in the PDF that
allows reuse of its text, so none is copied. A qualification is ANSSI's
decision after an audit. A scan is no part of that unless the auditor takes it.

A scan can show an auditor point-in-time evidence on keeping customers apart
(9.7 a), on keeping their network flows apart (13.2 a), on some paths toward
administration (9.7 c) and on versions with known flaws (12.11). Point 5.3 c)
asks for a risk assessment to cover, among other things, failed separation of
memory, compute, storage and network shared between customers, and incomplete
erasure when space is reallocated. Results can be input to that assessment.
They are not the assessment, and a result with no finding does not show that
the risk was assessed.

Not mapped, although they are near:

- 9.6, on administration interfaces. No rule checks that they cannot be
  reached from a public network.
- 10.2, on how network flows are encrypted where the provider encrypts them.
  The rules see whether encryption is set, not which algorithms, protocol
  versions or keys are used.
- 13.2 c), on encrypted tunnels for administration flows. GPW-322 and GPW-130
  read whether cluster traffic is encrypted, not how administration is reached.
- Quotas and limits (GPW-011, 019, 045, 050, 052, 104 and 106) and the
  confidential computing rules (GPW-300 to 309 and 323) are under none of these
  points. They concern capacity, and protection from the operator, rather than
  keeping customers apart.

10.1 a) asks for an encryption mechanism. GPW-321 reads the storage classes of
tenant volumes and GPW-320 the encryption of secrets in etcd. No rule looks at
GPU memory encryption there, and a probe that finds nothing left behind does not
show that anything was encrypted.

SecNumCloud itself says that virtualization is not equivalent to physical
separation. A scan does not tell you how your machines are separated physically.

## DORA

DORA is Regulation (EU) 2022/2554. It puts duties on financial entities, and an
oversight framework on critical ICT third-party service providers. Article 2
also lists other ICT third-party service providers. A provider that is not
designated as critical comes under it mostly through the contracts its financial
customers need under Article 30. The points of Delegated Regulation (EU)
2024/1774 are addressed to financial entities. This tool never says who is in
scope, and nothing here is legal advice.

A scan of a provider's cluster can be dated material that a financial customer
asks for. On a shared cluster, an audit by one customer may affect other
clients. Article 30(3)(e)(i) still requires unrestricted rights of access,
inspection and audit. Point (ii) of the same letter adds a right for the parties
to agree on other levels of assurance where the rights of other clients are
affected.

That right is something to write into a contract, not a question about how
secure the cluster is, so no finding can speak against it and nothing is mapped
to it. If the parties agree on such assurance, a `scan` and `verify` run can be
part of the material. It does not replace the access, inspection and audit
rights, and whether it is enough is for the parties to agree.

- 28(5) and 30(3)(c) ask about security in general. They take every built-in
  rule and probe, so that none was picked for a better result. A scan never
  runs all of them, so these two do not end in
  `nothing found by the mapped rules and probes`. Much of what they ask about
  is still outside any rule.
- Article 28(5) is about information security standards. A scan does not name
  one or check that a provider follows it.
- A probe run is not threat-led penetration testing (30(3)(d), Articles 26 and
  27), so nothing is mapped to it.
- Not mapped: availability, locations, incidents, exit plans, subcontracting
  and concentration risk (Article 29). A scan sees none of them.
- Article 6(2) of the Delegated Regulation says what the rules of an entity on
  encryption have to cover. GPW-320 and 321 read stored data, GPW-322 and 130
  cluster traffic. No rule looks at the rules themselves, at data in use or at
  key management.
- Article 9 of the Delegated Regulation, on capacity and performance, is not
  mapped. The quota rules see whether a limit is set, not how capacity is
  planned or watched. They are under 28(5), 30(3)(c) and 11(2)(b).
- Article 13(e) of the Delegated Regulation is not mapped. It is about
  encrypting connections that cross corporate, public, home, third-party or
  wireless networks, and a scan does not know which networks traffic crosses.
  GPW-322 and 130 are under 6(2).
- We did not read the technical standards on subcontracting, or the simplified
  framework of the Delegated Regulation for the entities of Article 16(1) of
  DORA. The points here are from its main framework.

Several rules are under SecNumCloud and DORA points and under no control of the
other frameworks, such as GPW-057 and 062 on shared GPUs. The other maps have not
been extended to them yet.

## FedRAMP 20x

`--framework fedramp20x` maps nothing itself. Under each SP 800-53 control it
repeats the Key Security Indicators (KSI) that name the control in FedRAMP's
rules file, identifiers only. The repository of that file has no license file,
so none of its names or statements are copied. The file is pinned to version 33
at commit `43e916b3ad2c2a82b1bc682df894ec10de25f195`.

A related control is not the indicator. A result does not validate a KSI, and
FedRAMP certification needs an assessment. Most indicators ask for persistent
review or persistent work. One scan is one day; scans on a schedule, with their
dates, come closer and still show only what they read.

Some indicators name the base controls AC-4 or SC-7, or an enhancement of a
control, that the map does not hold. They are not carried over, as with the ISO
crosswalk. So an indicator that is absent here may still have something to do
with what a scan found, and most indicators are about things a scan never sees.

## Left out

| Framework | Why |
|---|---|
| SOC 2 | Not mapped. The download page for the criteria asks for an account, and we have not read them |
| PCI DSS | Not mapped. We have not read it |
| CSA CCM | Not mapped. We have not cleared its terms of use for this |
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
| SP 800-234 AC-2, assigned nodes | GPW-108, GPW-112, 120, 121, 122 |
| SP 800-53 AC-3, access enforcement | B5, GPW-008, 009, 046, 047, 053, 066, 082, 100, 114, 074, 075, 076, 077, 084 |
| SP 800-53 AC-4(21), separation of flows | B4, B6, GPW-003, 014, 058, 059, 060, 067, 201, 088, 089, 085, 086, 087 |
| SP 800-53 AC-6, least privilege | GPW-004, 005, 012, 013, 021, 042, 051, 054, 055, 070, 073, 078, 079, 083 |
| SP 800-53 CM-6, configuration settings | GPW-015, 016, 022, 023, 024, 028, 030, 031, 032, 039, 069, 070, 071, 073, 074, 075, 076, 077, 083, 084, 101, 102, 109, 111, 115, 116 |
| SP 800-53 SC-4, shared resources | B1, B2, B3, GPW-001, 006, 007, 035, 036, 048, 065, 068, 072, 092, 103, 107, 110, 117, 118, 119, 124 |
| SP 800-53 SC-7(21), isolation of components | B4, GPW-010, 043, 044, 061, 080, 201, 202, 088, 089 |
| SP 800-53 SC-39, process isolation | GPW-001, 002, 004, 005, 015, 018, 101 |
| SP 800-53 SI-2, flaw remediation | GPW-056, 113 |
| AI Conformance `secure_accelerator_access` | B5, B1, GPW-008, 009, 046, 081 |
| NIS2 Annex 6.8.1 | B4, GPW-010, 043, 044, 058, 059, 201, 088, 089 |
| NIS2 Annex 6.8.2(e) | B4, GPW-003, 010, 014, 043, 044, 061, 201, 202, 088, 089 |
| NIS2 Annex 6.7.2 | B4, B6, GPW-010, 043, 044, 058, 059, 060, 061, 067, 080, 201, 088, 089, 085, 086, 087 |
| NIS2 Annex 6.3 | GPW-015, 016, 022, 023, 024, 028, 030, 031, 032, 039, 069, 070, 071, 073, 074, 075, 076, 077, 083, 084, 101, 102, 109, 111, 115, 116 |
| NIS2 Annex 11.2 | GPW-021, 042, 054, 055, 078, 079, 112 |
| NIS2 Annex 11.3 | GPW-021, 042, 051 |
| BSI C5:2026 OPS-31 | B1, B2, B3, GPW-001, 006, 007, 035, 036, 048, 065, 068, 072, 092, 103, 107, 110, 117, 118, 119, 123, 124 |
| BSI C5:2026 COS-06 | B4, GPW-003, 010, 014, 043, 044, 058, 059, 060, 061, 201, 202, 088, 089, 085, 086, 087 |
| BSI C5:2026 COS-05 | GPW-003, 010, 044, 080, 202 |
| BSI C5:2026 OPS-35 | GPW-001, 002, 004, 005, 015, 016, 018 |
| BSI C5:2026 OPS-26 | GPW-022, 023, 024, 028, 030, 031, 032, 039, 069, 070, 071, 073, 074, 075, 076, 077, 083, 084, 101, 102, 109, 111, 115, 116 |
| BSI C5:2026 IAM-06 | GPW-021 |
| SecNumCloud 3.2 5.3 c) | B1, B2, B3, B4, B5, B6, GPW-001, 002, 003, 004, 005, 006, 007, 008, 009, 010, 014, 015, 018, 020, 025, 026, 027, 029, 035, 036, 037, 038, 043, 044, 046, 047, 048, 049, 057, 058, 059, 060, 061, 062, 063, 065, 067, 068, 072, 091, 100, 101, 102, 103, 105, 107, 110, 115, 116, 117, 118, 119, 123, 124, 201, 202, 088, 089 |
| SecNumCloud 3.2 9.7 a) | B1, B2, B3, B4, B5, B6, GPW-001, 002, 003, 004, 005, 006, 007, 008, 009, 010, 014, 015, 018, 020, 021, 025, 026, 027, 029, 034, 035, 036, 037, 038, 042, 043, 044, 046, 047, 048, 049, 051, 053, 054, 057, 058, 059, 060, 061, 062, 063, 064, 065, 066, 067, 068, 072, 091, 100, 101, 102, 103, 105, 107, 109, 110, 114, 115, 116, 117, 118, 119, 123, 124, 201, 202, 088, 089 |
| SecNumCloud 3.2 9.7 c) | GPW-003, 010, 044, 202 |
| SecNumCloud 3.2 10.1 a) | B1, B2, B3, GPW-320, 321 |
| SecNumCloud 3.2 12.11 | GPW-056, 113 |
| SecNumCloud 3.2 13.2 a) | B4, B6, GPW-003, 010, 014, 043, 044, 058, 059, 060, 061, 067, 130, 201, 202, 322, 088, 089 |
| DORA Article 28(5) | B1, B2, B3, B4, B5, B6, GPW-001, 002, 003, 004, 005, 006, 007, 008, 009, 010, 011, 012, 013, 014, 015, 016, 017, 018, 019, 020, 021, 022, 023, 024, 025, 026, 027, 028, 029, 030, 031, 032, 033, 034, 035, 036, 037, 038, 039, 040, 041, 042, 043, 044, 045, 046, 047, 048, 049, 050, 051, 052, 053, 054, 055, 056, 057, 058, 059, 060, 061, 062, 063, 064, 065, 066, 067, 068, 069, 070, 071, 072, 073, 074, 075, 076, 077, 078, 079, 080, 081, 082, 083, 084, 091, 092, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 130, 201, 202, 300, 301, 302, 303, 304, 305, 306, 307, 308, 309, 320, 321, 322, 323, 088, 089, 085, 086, 087, 401, 402, 403, 404, 405, 406, 407, 408, 409 |
| DORA Article 30(2)(c) | B1, B2, B3, B4, B5, B6, GPW-001, 002, 003, 004, 005, 006, 007, 008, 009, 010, 014, 015, 018, 020, 021, 025, 026, 027, 029, 034, 035, 036, 037, 038, 042, 043, 044, 046, 047, 048, 049, 051, 053, 054, 057, 058, 059, 060, 061, 062, 063, 064, 065, 066, 067, 068, 069, 070, 071, 072, 073, 074, 075, 076, 077, 083, 084, 091, 092, 100, 101, 102, 103, 105, 107, 109, 110, 114, 115, 116, 117, 118, 119, 123, 124, 130, 201, 202, 320, 321, 322, 088, 089 |
| DORA Article 30(3)(c) | B1, B2, B3, B4, B5, B6, GPW-001, 002, 003, 004, 005, 006, 007, 008, 009, 010, 011, 012, 013, 014, 015, 016, 017, 018, 019, 020, 021, 022, 023, 024, 025, 026, 027, 028, 029, 030, 031, 032, 033, 034, 035, 036, 037, 038, 039, 040, 041, 042, 043, 044, 045, 046, 047, 048, 049, 050, 051, 052, 053, 054, 055, 056, 057, 058, 059, 060, 061, 062, 063, 064, 065, 066, 067, 068, 069, 070, 071, 072, 073, 074, 075, 076, 077, 078, 079, 080, 081, 082, 083, 084, 091, 092, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 130, 201, 202, 300, 301, 302, 303, 304, 305, 306, 307, 308, 309, 320, 321, 322, 323, 088, 089, 085, 086, 087, 401, 402, 403, 404, 405, 406, 407, 408, 409 |
| DORA RTS 2024/1774 Article 6(2) | GPW-130, 320, 321, 322 |
| DORA RTS 2024/1774 Article 10(2) | GPW-056, 113 |
| DORA RTS 2024/1774 Article 11(2)(b) | GPW-011, 015, 016, 019, 022, 023, 024, 025, 026, 027, 028, 029, 030, 031, 032, 033, 034, 039, 040, 041, 045, 050, 052, 069, 070, 071, 073, 074, 075, 076, 077, 083, 084, 101, 102, 104, 106, 109, 111, 115, 116, 130, 320, 321, 322 |
| DORA RTS 2024/1774 Article 13(a) | B4, B6, GPW-003, 010, 014, 043, 044, 058, 059, 060, 061, 067, 201, 202, 088, 089 |
| DORA RTS 2024/1774 Article 13(c) | GPW-003, 010, 044, 202 |
| DORA RTS 2024/1774 Article 21(a) | B5, GPW-002, 004, 005, 008, 009, 012, 013, 017, 018, 021, 025, 026, 027, 029, 042, 046, 047, 051, 053, 054, 055, 064, 066, 070, 073, 074, 075, 076, 077, 083, 084, 100, 108, 112, 114, 120, 121, 122 |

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
