# Changelog

Changes that users notice. Each release has a dated section, and its text is
the text of the GitHub release. The version rules are in
[docs/RELEASING.md](docs/RELEASING.md#version-numbers).

## Unreleased

### Added

- Five rules on shared storage between tenants
  ([what they read](docs/GUIDE.md#shared-storage-gpw-068-to-gpw-072)):
  GPW-068 for volumes of two tenants on one directory, GPW-069 for a shared
  file system driver that allows inline volumes, GPW-070 for the WEKA plugin in
  NFS mode, GPW-071 for a Storage Scale driver that does not verify
  certificates and GPW-072 for a tenant host path or node volume that reaches
  the kubelet's volume directories. They were tried on made-up objects only.
  `gpuwarden controls` counts them toward SP 800-53 SC-4 and CM-6, NIS2 Annex
  6.3 and BSI C5 OPS-26 and OPS-31. With
  declared platform namespaces, GPW-068 and 072 are not fully judged.
- A live scan now lists PersistentVolumes and CSIDrivers. Apply
  `deploy/scanner-rbac.yaml` again, or the scan exits 3.
- `scan --tenant-label <key>` and `--tenant-map <file>` (also `tenantLabel` and
  `tenantMap` in the config file, `TenantLabel` and `TenantMap` in `pkg/scan`)
  say which namespaces belong to one tenant, as with Capsule. GPW-035 to 038,
  048, 058, 059, 065 and 068 then count tenants, not namespaces. Grants and
  per-namespace rules do not change. Nothing is grouped on its own. A label is
  used only in a live scan, and only when tenants cannot write it. The report
  says what was grouped, what was kept apart and how many findings that took
  out, under `scope.tenantGrouping`. `gpuwarden controls` does not count those
  rules as fully judged in such a report.
- `gpuwarden controls` lists which rules and probes are evidence toward NIST
  SP 800-234, SP 800-53 Rev 5 and the Kubernetes AI Conformance requirement
  `secure_accelerator_access`, and what each one leaves open. With
  `--results scan.json` and `--verify verify.json` it says for each control
  what speaks against it, what ran and found nothing and what was not judged
  ([controls](docs/CONTROLS.md)).
- `gpuwarden controls --framework` adds points of the Annex to NIS2
  Implementing Regulation (EU) 2024/2690 and criteria of BSI C5:2026, and can
  show the ISO/IEC 27001:2022 identifiers that NIST's crosswalk lists for the
  SP 800-53 controls. Without the flag the output does not change
  ([frameworks](docs/CONTROLS.md#frameworks)).
- The JSON report records `scope.namespace`, the value of `--namespace`, and
  `check` for each rule in `catalogue.rules`. A Kubernetes or OpenShift report
  now always has a `scope` object.
- A Grafana dashboard for the metrics, in
  `deploy/prometheus/grafana/gpuwarden.json`. A missing, failed, incomplete or
  old result shows as such and never as zero findings. The Helm chart can
  install it as a ConfigMap for the Grafana sidecar
  (`grafanaDashboard.enabled`, off by default).
- The Helm chart has been run on plain Kubernetes, in a lab without GPUs
  ([what was tested](docs/INTEGRATIONS.md#what-was-tested)).
- `gpuwarden scan --policyreport <file>` writes the findings as
  `wgpolicyk8s.io/v1alpha2` `PolicyReport` and `ClusterPolicyReport` objects,
  for viewers that do not read OpenReports. It says the same as
  `--openreports`. Tried in Policy Reporter 2.20.1 and 3.11.2
  ([what was seen](docs/INTEGRATIONS.md#what-was-tried-in-a-viewer)). Apply one
  of the two formats, not both.
- Recordings say whether every process was read, in `source_state` records,
  with the pods concerned. `anomaly` and `correlate` treat a host view with a
  gap as incomplete, and `anomaly` exits 3 on a recording with nothing but
  state records. Version 0.1.0 of the readers judges nothing from them.
- The chart value `agent.appArmorUnconfined`, off by default.
- A Kubernetes scan judges Slurm clusters that the Slinky slurm-operator or
  Soperator run: it reads `slurm.conf`, `cgroup.conf` and `gres.conf` from
  their ConfigMaps and applies the Slurm rules. Secrets are never read. What a
  ConfigMap does not show is listed as not judged
  ([how](docs/GUIDE.md#slurm-on-kubernetes)). Apply `deploy/scanner-rbac.yaml`
  again to let the scanner list the custom resources. Two different
  definitions of one of these objects in a file scan make it incomplete.
- `--slurm-namespaces` (config key `slurmNamespaces`) declares namespaces that
  hold a Slurm cluster and no Kubernetes tenant. In them GPW-011, 034, 039 and
  045 no longer report, and GPW-012 and 013 skip privileged containers, which
  GPW-004 still reports. The declaration is not checked against RBAC. The text
  output and the JSON field `slurmQuieted` list what it quieted, and
  `gpuwarden controls` shows those rules as gaps.
- GPW-032 and GPW-041 no longer report two webhooks that split pods by
  scheduler name and are otherwise the same. GPW-041 now also names tenant
  namespaces that neither of such mutating webhooks selects.
- The remediation of GPW-032 says what to do for a webhook that needs its
  condition, such as slurm-bridge's.
- `gpuwarden scan --nfs-dir` reads the saved output of `exportfs -v` from a
  Linux NFS server and flags exports that weaken separation between tenants:
  root access for clients that are not declared administration hosts (GPW-073),
  exports to everyone or to very wide networks (GPW-074), `insecure` (GPW-075),
  `sec=sys` (GPW-076) and a directory that gives more than a stricter export
  inside it (GPW-077).

### Changed

- With `--namespace`, `--openreports` writes only the `Report` of that
  namespace and no `ClusterReport`. It says how many of the findings it reported
  are left out and holds the rules that were skipped or could not run.

### Fixed

- The hostPID agent of 0.1.0 (`deploy/agent/optional/hostpid.yaml` and the
  chart's `agent.hostPID`) could not see any process that did not run as root,
  so a pod that used a GPU without asking stayed out of the process view by
  running as another user. Only the gauge
  `gpuwarden_agent_proc_unreadable_processes` showed it. If you use this
  variant: apply the new manifest or upgrade the chart, upgrade the agent and
  `anomaly` and `correlate` together, on OpenShift apply the SCC file again,
  and do not read "no finding" from earlier recordings as clean. The variant
  now also adds `CAP_DAC_READ_SEARCH`, which lets the pod read any file it can
  reach on the node, so weigh that first. The default agent is not affected.
- On nodes with AppArmor the variant still cannot read host processes and
  unconfined or privileged pods. It now records that. Running it without a
  profile is a separate opt-in
  ([the risk](docs/TELEMETRY.md#nodes-with-apparmor)).
- A pod could also hold a GPU out of the agent's view with a thread that
  unshared its files, by exiting its main thread, or by closing the device
  after mapping it. The agent now looks for these in pod processes.
  [Not every way is covered](docs/TELEMETRY.md#no-unreadable-process-is-not-a-complete-view).
- With the cgroupfs driver on cgroup v2, the hostPID agent took other pods for
  host processes, which are only reported at low severity.
- A tenant process with a very large number of open files or mappings could run
  the agent out of memory, and the node then recorded nothing. The agent now
  reads them a few at a time, keeps a bounded amount, and shares its time
  between pods. The hostPID variant gets a CPU limit of 500m, in the manifest
  and in the chart, where a limit you set yourself still counts.
- The agent counted nothing when it could list a process's files but was
  refused the links. It now counts such a process as unreadable, and no longer
  counts a process that exited during the scan.
- Applying the OpenReports file of a `--namespace` scan could drop findings from
  other namespaces and from the `ClusterReport`, because those objects held only
  part of them.
- The report files now say when system namespaces were left out, as a `skip`
  result named `system-namespaces`.
- With two report files, one that cannot be written no longer leaves the other
  already replaced.
- Also in 0.1.0: a tenant who can create pods could keep GPW-009 and GPW-047
  quiet by requesting a GPU resource that does not exist, such as
  `nvidia.com/mig-none`, on a pod with `nodeName`. Kubernetes starts such a pod.
  These rules now count a request only when it can be handed out: with
  `nodeName` the node has to offer it, without it the name has to be one the
  device plugin, a sharing config of a platform namespace or a live node
  offers. A namespace is not trusted for its name alone. If you installed the device plugin with renamed resources in a
  namespace of your own, name it with `--platform-namespaces`. GPW-009 also no
  longer accepts an AMD or Intel request as a reason for
  `NVIDIA_VISIBLE_DEVICES`.
- Also in 0.1.0: GPW-009 did not see `NVIDIA_VISIBLE_DEVICES` set through a
  ConfigMap (`valueFrom` or `envFrom`) or a field of the pod. It does now. What
  it cannot read, such as a Secret, is listed as not judged.
- Also in 0.1.0: one container with a GPU kept GPW-047 quiet for the whole pod.
  Containers without a request that set the variable or run a CUDA or NVIDIA
  image are now reported as low.
- Also in 0.1.0: the telemetry agent counted made-up `nvidia.com/mig-*` names
  and AMD or Intel requests as GPU requests, which could hide ANM-001. It now
  counts NVIDIA GPUs only. By default the agent cannot read its Node and takes
  `nvidia.com/gpu`, `nvidia.com/gpu.*` and MIG profile names on trust, so a
  request the node cannot serve can still hide ANM-001. Node access is a new
  opt-in (`agent.nodeAccess` in the chart) that closes this.
- `deviceclass.resource.kubernetes.io/gpu.nvidia.com` and names such as
  `nvidia.com/vgpu`, `pgpu` or `a100` that a live node offers no longer give
  false GPW-009 and GPW-047 findings.
- Also in 0.1.0: GPW-009 did not see GPUs asked for through a mount of
  `/dev/null` below `/var/run/nvidia-container-devices`. It does now. This
  matters where NVIDIA's container toolkit accepts device lists from volume
  mounts and tenants may use hostPath volumes. Scan again if that is your
  cluster.

## 0.1.0 - 2026-12-23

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
