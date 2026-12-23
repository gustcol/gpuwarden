# Changelog

Changes that users notice. Each release has a dated section, and its text is
the text of the GitHub release. The version rules are in
[docs/RELEASING.md](docs/RELEASING.md#version-numbers).

## Unreleased

### Added

- `gpuwarden controls` lists which rules and probes are evidence toward NIST
  SP 800-234, SP 800-53 Rev 5 and the Kubernetes AI Conformance requirement
  `secure_accelerator_access`, and what each one leaves open. With
  `--results scan.json` and `--verify verify.json` it says for each control
  what speaks against it, what ran and found nothing and what was not judged
  ([controls](docs/CONTROLS.md)).
- The JSON report records `scope.namespace`, the value of `--namespace`, and
  `check` for each rule in `catalogue.rules`. A Kubernetes or OpenShift report
  now always has a `scope` object.

## 0.1.0 - 2026-12-23

- `deploy/slurm/gpuwarden-sacct-export.sh` writes one `sacct` export per day,
  with a systemd service and timer. `correlate` reads the period and the flags
  from the file, so it needs no `--sacct-span`, and refuses a file that was
  cut, joined or edited. The report says when each export was saved. The script
  skips days that `slurmdbd` may have purged, waits for the `slurmctld` queue
  to `slurmdbd` to drain, and takes only a directory that others cannot write
  to. It ran on a real Slurm (25.11.9 built from
  source, 24.11.5 from Debian) in a lab without GPUs, not under a real cron or
  systemd.
- The Slurm scan, `correlate` and the node check hooks have run on a real Slurm
  for the first time, in the same lab
  ([what ran](docs/GUIDE.md#what-has-run-on-a-real-slurm)).
- `gpuwarden correlate --lists <file>` reads your own lists of mining pool
  endpoints, process names and agreed GPU shares. Matches add to XLR-002, and
  the new rule XLR-006 reports tenants that were allocated more GPUs than
  agreed. Nothing is shipped or downloaded. Tried on synthetic recordings
  only.
- `gpuwarden correlate --sacct-span <start>/<end>` states what `sacct -S` and
  `-E` were given, that the export used `-D` and that it was saved at or after
  the end. A file cannot show which jobs it leaves out, so without it no job is
  named from `sacct` alone and no tenant is judged to be within its GPU share
  from `sacct`. The same applies when a requeued job has one row and nothing
  in the file shows `-D`. What rests on a job shown as running says so.
- `deploy/gcm/gpuwarden_check.py` runs `gpuwarden node-check` as a Meta GCM
  health check, with GCM's arguments, logs, sinks and exit codes. It was run
  inside GCM in a container with made-up node data, not on a GPU node or under
  Slurm.
- GPW-067 reports a GPU metrics exporter (dcgm-exporter, AMD
  device-metrics-exporter or Intel XPU Manager) whose metrics name the pods
  that use each GPU, with no authentication and no NetworkPolicy that keeps
  other namespaces away. A default NVIDIA GPU Operator install gets this
  finding. It is judged in platform namespaces too.
- `gpuwarden verify b6` fetches the exporter's `/metrics` from a tenant pod
  and says whether it got them. It keeps no names from them. `gpuwarden
  verify` without probe names now runs it too, and ends inconclusive when it
  finds no exporter.
The first release. GPUWarden checks whether tenants on a shared GPU cluster are
really kept apart. It reads Kubernetes, OpenShift, Slurm and InfiniBand settings
and says what lets one tenant reach another. This is early software: it has run
on lab clusters and rented machines, and nothing has been validated in
production.

If you built GPUWarden from source before this release, read the Security part
first and scan again.

### Security

- Anyone who could create objects in a namespace could hide findings. An object
  that named another one as its controller was left out of the report when both
  had the same rule and message, even if it ran a different image or was not a
  workload at all, such as a RayCluster, a RoleBinding or a
  NetworkAttachmentDefinition. That is how a second binding of `cluster-admin`
  to `system:authenticated` could go unreported. The other object's finding was
  still reported. An object is now merged only when its pod spec was read and
  compared. Every build from source before this release is affected; scan again if
  you rely on earlier reports.
- `gpuwarden verify b1` could report PASS on a MIG GPU although writer and reader
  had used different slices. It now compares the MIG devices and is inconclusive
  without a match. Repeat the probe if you relied on it for MIG.

### Added

**Scan**

- `gpuwarden scan`: 99 rules for Kubernetes, OpenShift, Slurm and InfiniBand. It
  reads a live cluster (not for InfiniBand) or saved files, changes nothing, and
  writes text, JSON or a single HTML page. A check it could not run is listed as
  skipped, and an incomplete scan exits 3 instead of passing for a clean one.
- The rules cover pod and namespace isolation, GPU sharing and MIG, the GPU
  Operator, GPU metrics exporters, inference servers, secondary networks, vGPU
  limits, admission webhooks, versions with known flaws, encryption settings and
  confidential computing. `gpuwarden rules` lists them all.
- InfiniBand partitions and subnet manager settings come from saved OpenSM files
  (`--fabric-dir`) or from NVIDIA UFM (`gpuwarden collect-ufm`, GET requests
  only).
- `scan --dir` trusts nothing the files say about the cluster, reads manifests
  the way `kubectl` does, and is incomplete when a file has more than one
  meaning.
- Findings of a pod merge into its workload only when the pod runs the same
  thing. A pod that differs in scheduling or compute is named on the workload's
  finding, in `differingPods`. Clusters where a service mesh or a webhook changes
  every pod get a finding per pod.

**Probes and nodes**

- `gpuwarden verify`: probes that act as one tenant and try to reach another
  through GPU memory (B1), shared memory (B2), scratch files (B3), the network
  (B4), a GPU it never asked for (B5) or the GPU metrics exporter (B6). Each has
  a control that must leak first; without it the result is inconclusive. For lab
  clusters only: it creates pods, some privileged.
- B6 looks twice, right after the tenant's pod starts and again 30 seconds
  later. On k3s a tenant's own egress policy started late on new pods, so they
  could read the metrics for a moment. That is a LEAK. An ingress policy on the
  exporter blocked it from the first try.
- `gpuwarden node-check`: isolation checks on one GPU node, for Slurm's health
  check, Prolog and Epilog, Node Health Check, Node Problem Detector and Meta
  GCM. It also reads the setup of AMD SEV-SNP, Intel TDX and the NVIDIA GPU CC
  mode. That is what the node reports, not an attestation.
- `gpuwarden attest`: checks an AMD SEV-SNP report and an NVIDIA attestation
  token offline against your own nonce. No NVIDIA root is built in: you name the
  certificate to trust.

**Recordings**

- `gpuwarden agent` and `gpuwarden anomaly`: record which pod or Slurm job uses
  each GPU on a node, then look for GPU use that nobody requested.
- `gpuwarden correlate`: joins scheduler, GPU, network and host records and looks
  for signs of data leaving, hidden mining and tenants that hold more GPUs than
  agreed. It names a job or tenant only when the records prove it. Experimental.
- `deploy/slurm/gpuwarden-sacct-export.sh` saves one `sacct` export a day for it,
  and `gpuwarden flows` converts NetObserv flow logs.

**Fits into other tools**

- Output as SARIF with a GitHub Action, DefectDojo import files, OpenReports
  objects and Prometheus metrics (`--metrics`, `gpuwarden exporter`).
- `gpuwarden aicr`, a validator for NVIDIA AI Cluster Runtime, and a step for
  NVIDIA's AI Cloud Validation Suite.
- `pkg/scan`, a Go package to run the Kubernetes and OpenShift rules in your own
  program. See [docs/EMBEDDING.md](docs/EMBEDDING.md).
- A Helm chart in `charts/gpuwarden` for the scheduled scan, its exporter and the
  node agent.
- Downloads for linux and darwin (amd64 and arm64) with signed checksums and an
  SBOM, a multi-arch container image, and a krew manifest so it can run as
  `kubectl gpuwarden`.
- `lab/gpu`: scripts that test GPUWarden on a GPU machine you rent. See
  [docs/GPU-LAB.md](docs/GPU-LAB.md).

### What has been tested

| Part | Tested on | Still open |
|---|---|---|
| Kubernetes and OpenShift rules | Every rule on examples, most of them live on k3s and OKD 4.20 lab clusters, a few GPU rules on a k3s node with an A100 | Most GPU rules on a cluster with GPUs |
| Slurm rules and node hooks | Slurm 25.11.9 and 24.11.5 in a lab without GPUs. One node with an A100 for GPU access without a request | A production cluster, a real cron or systemd setup |
| GPU memory probe | NVIDIA RTX A6000 in Docker, A100 80 GB on one k3s node with and without MIG | Several GPUs or nodes |
| Shared memory, scratch and network probes | k3s and OKD 4.20 | Managed GPU clouds |
| Unrequested GPU probe | k3s with one A100: a pod with the `nvidia` RuntimeClass got the GPU with the default runtime setting, and not with it off | Other platforms |
| GPU metrics probe | k3s with an A100 and the GPU Operator, k3s and OKD 4.20 with a stand-in exporter: a leak without an ingress policy on the exporter | A pass on k3s, see below |
| `agent` | One GPU host, and as a DaemonSet on one k3s node with an A100 | Several GPU nodes |
| `correlate` | Synthetic records, and `sacct` and `scontrol` output of the Slurm lab | Real GPU and network records |
| InfiniBand rules, `collect-ufm` | Saved files, OpenSM on the ibsim simulator, and a simulated UFM | A real fabric, a real UFM |
| `attest` | An AMD SEV-SNP report from a rented confidential VM, and made-up NVIDIA tokens | A real NVIDIA token, a confidential GPU |
| Helm chart | OKD 4.20 | Plain Kubernetes |
| GitHub Action, DefectDojo | A pull request, DefectDojo 3.6.200 | |
| OpenReports, NetObserv, AI Cluster Runtime, AI Cloud Validation Suite, GCM | Test files, made-up data or a container | The real thing |

### Known limits

- `correlate` misses the slow leak and the paused variant in its own synthetic
  evaluation, and reports a planned agent outage as an attack. See
  [docs/CORRELATE.md](docs/CORRELATE.md).
- MIG was tested with the GPU memory probe, not with the agent.
- B6 is inconclusive, not a pass, where the network refuses a connection instead
  of dropping it, because a closed port looks the same. The policy controller
  built into k3s does that.
- The network rules read what objects and saved files declare, not what a switch
  or subnet manager enforces.
- The tests above ran on builds from before the release and were not repeated with
  the published downloads. Installing through krew has not been tried against a
  published release, and GPUWarden is not in the krew index yet.
