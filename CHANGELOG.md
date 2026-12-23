# Changelog

Changes that users notice. Each release has a dated section, and its text is
the text of the GitHub release. The version rules are in
[docs/RELEASING.md](docs/RELEASING.md#version-numbers).

## Unreleased

### Added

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

### Changed

- XLR-002 names the Slurm job and account of a finding about a node from the
  records that carry the name: listed flows, or a process in a job cgroup.
  Small regular flows to unlisted peers in the same finding are not judged, and
  a note says so. A process still names its job when the listed flows next to
  it cannot be placed, unless one of them cannot be that job's. A named finding
  shows no peer from other records. Listed flows in jobs of one account that
  followed one another name the account alone. Regular flows alone name nobody,
  and a note says which job held the node.
- Once `sacct` files or `scontrol` output name two clusters, or one `sacct`
  file has a `Cluster` column and another does not, no job of any `sacct` file
  is used.
- With `--sacct-span`, or exports that state their period, the GPU share window
  of XLR-006 ends where the period ends. Over quiet days only the last share
  window is judged.
- The documented `sacct` command for `correlate` now has `-D`, so that the
  earlier runs of a requeued job are listed.
- A live scan lists Services. Apply `deploy/scanner-rbac.yaml` again: with the
  old role the scan says it is incomplete and exits 3.

### Fixed

- `gpuwarden verify b6` could say LEAK in one run and INCONCLUSIVE in the next
  on the same setup, because a tenant's egress policy started late on the new
  client pod. It now looks right after the pod starts and again 30 seconds
  later, and says LEAK when only the first look reached the exporter. A run
  takes about 30 seconds longer.
- Only a Pod, ReplicaSet, Job or ReplicationController is merged into an owner,
  as the guide said. A Deployment or other workload that named a controller of
  its own kind was merged too.
- `kubernetes.io/config.*` annotations are no longer ignored on differing pods,
  and the pod addresses noted by Calico and the AWS VPC CNI only while they
  match the pod's status.
- `gpuwarden verify b1` on a MIG GPU could PASS without writer and reader
  having used the same slice, because every slice reports the whole GPU's UUID.
  It now compares the MIG device UUIDs and is INCONCLUSIVE without a match.
- `scontrol listpids` output with a `-1` PID on an `extern` step, or with only
  `No job steps exist on this node.`, is no longer counted as unreadable.
- XLR-003 no longer says that no Slurm job held a node when a long flow record
  starts before a job and runs into it.
- The export script says that `slurmdbd` cannot be reached, with exit 3,
  instead of blaming the user's rights.
- The Slurm Prolog, Epilog and health check hooks and the NHC check say when
  the node check was killed for taking too long.
- Pods of a DaemonSet or Deployment that a custom resource owns, as operators
  do, repeated every finding of the workload. They now merge into it. Findings
  on workloads keep their fingerprints. If you dismissed the workload's finding
  in another tool, you no longer see its pods there either.
- A dismissed finding on a workload also covers its pods that differ from the
  template in scheduling, compute or an annotation nothing is known to read,
  since they are listed on that finding.
- A ReplicaSet or Job is now merged into a workload only when it holds the
  same pod spec as the workload's template. A pod may also differ in scheduling
  and in cpu, memory, ephemeral storage and huge pages; the workload's finding
  then names up to five such pods and the fields that differ, in the new
  `differingPods` field. A pod with an annotation that nothing known writes or
  reads is listed there too, by key. A pod with any other difference keeps all
  its findings. Expect them for each pod where a service mesh injects a sidecar
  or a webhook injects a variable, a volume or a label.
- A confirmed pod finding is no longer merged into an unconfirmed finding on
  its workload, as GPW-012 had on OpenShift when the SCCs were not read.
- The help for `--platform-namespaces` named only GPW-034 to 039. The flag
  affects more rules, and the help and the guide now list them.
- A live scan inside a pod failed with "connection to the server
  localhost:8080 was refused" when the pod had no kubeconfig, so the scan job
  of the Helm chart and of `deploy/prometheus` never ran. `kubectl` ignores the
  pod's service account when it gets `--request-timeout`, so GPUWarden now
  leaves that flag out there.
- The `Dockerfile` did not build, because it did not copy `internal`. CI now
  builds the images.
- `correlate` took more than 64 runs of one job ID as contradicting rows, so a
  job requeued that often lost its XLR-004 finding.
- `correlate`: XLR-003 and XLR-004 could name the wrong Slurm job and tenant
  for traffic of a node. XLR-003 took the only job that overlapped the
  transfer, even one that held the node for part of it, and XLR-004 took the
  job at the start of a flow record that ran on past it. The findings are still
  reported, now without a job or tenant when the records do not all fall inside
  one job, the node also runs pods, or `--sacct-span` does not cover them.
- `correlate`: XLR-004 gave both tenants as the tenant of an end that two
  held. It now says the flow belongs to one of them and names neither as the
  tenant.
- `correlate`: XLR-001 and XLR-003 counted "no Slurm job held this node" as
  evidence although the `sacct` file could be missing the job. It now counts
  only in a period stated with `--sacct-span`, so these findings can be rated
  lower without it. The rule is then `degraded` and the run exits 3.

### Security

- Anyone who could create objects in a namespace could hide findings. An object
  that named another one as its controller was left out of the report when both
  had the same rule and message, even if it ran a different image or was not a
  workload at all, such as a RayCluster, a RoleBinding or a
  NetworkAttachmentDefinition. That is how a second binding of `cluster-admin`
  to `system:authenticated` could go unreported. The other object's finding was
  still reported. Every build before this one is affected. An object is now
  merged only when its pod spec was read and compared. Scan again if you rely
  on earlier reports.

## 0.1.0 (not released yet)

The first release. This is early software: nothing has been validated in
production.

### Added

- A Helm chart in `charts/gpuwarden` for the scheduled scan with its Prometheus
  exporter and, as an option, the node agent. You build the images yourself. The
  chart was installed on OKD 4.20, not on plain Kubernetes yet.
- `gpuwarden attest nonce` and `gpuwarden attest verify`: check an AMD SEV-SNP
  report and an NVIDIA attestation token offline against your own nonce. Tested
  on made-up evidence with test keys, on one published SEV-SNP report (from
  go-sev-guest) and on the format of one published NRAS token (from NVIDIA's
  attestation-sdk, whose signature can no longer be checked). Not tried on real
  hardware of our own. No NVIDIA root is built in: you name the certificate to
  trust, and token items say "signed under the anchor you gave". Claims version
  4.0 has never been tried on a real token.
- `gpuwarden node-check`: isolation checks on one GPU node, for the health
  check slots of Slurm, Node Health Check and Node Problem Detector.
  Experimental: it ran on one host with an NVIDIA GPU, as a normal user, and
  has not run on a live Slurm cluster.
- Nine `cc-` checks in `gpuwarden node-check` for the setup of AMD SEV-SNP, Intel
  TDX and the NVIDIA GPU CC mode, with `--expect-confidential` and
  `--conf-compute-file`. They show what the node reports, which its root can
  fake, and are no attestation. Experimental: they have not been tried on a host
  with SEV-SNP, TDX or a confidential GPU.
- `gpuwarden flows --from netobserv`: converts NetObserv flow logs for
  `correlate --flows`. It has not been tried on a live NetObserv.
- `gpuwarden aicr`: the live scan as an external validator for NVIDIA AI Cluster
  Runtime, written against the source of v1.5.0. It has never run inside AI
  Cluster Runtime.
- `deploy/ai-cloud-validation`: a step script and two configs for NVIDIA's AI
  Cloud Validation Suite (`isvctl`). Tried with suite v1.2.0 on saved test files
  only. No provider has used it.
- `gpuwarden scan`: 98 rules for Kubernetes, OpenShift, Slurm and InfiniBand.
  It reads a live cluster (not for InfiniBand) or saved files, changes nothing,
  and writes text, JSON or a single HTML page. A check it could not run is
  listed as skipped.
- GPW-066 reports an inference server (vLLM, SGLang, Triton, TGI, Ollama or the
  Dynamo frontend) that other tenants can call without authentication. A live
  scan now also lists admin network policies.
- GPW-058 to GPW-061: secondary networks on Kubernetes and OpenShift (Multus,
  SR-IOV, macvlan and others). They read manifests and live objects, say what
  they cannot judge, and have not been tried on a real cluster.
- GPW-062 to GPW-065, for tenant namespaces: HAMi or Volcano vGPU limits turned
  off from the pod spec, network volumes written straight into a pod,
  administration and development switches on inference servers, and GPU shares
  held by more than one tenant.
- GPW-056 judges the versions of YuniKorn, Volcano, Argo Workflows, vLLM,
  SGLang, Triton and Dynamo images too.
- `gpuwarden verify`: probes that act as one tenant and try to reach another
  through GPU memory, shared memory, scratch files, the network or a GPU it
  never asked for. For lab clusters only: it creates pods, some privileged.
- `gpuwarden agent` and `gpuwarden anomaly`: record which pod uses each GPU on
  a node, then look for GPU use that nobody requested. The agent reads the
  dcgm-exporter metric names used up to 4.8.4 and the ones introduced in 4.9.0,
  and reports GPU use as unknown when it finds neither.
- The Slurm rules read the output of releases 24.05 to 26.11, as checked in the
  Slurm source and not yet on a live cluster. A setting that cannot be judged is
  listed and makes the scan incomplete.
- GPW-114: Slurm metrics that can be read without a login, on Slurm 25.11 and
  newer.
- Confidential computing checks, GPW-300 to GPW-309 and GPW-323. They run only
  where confidential computing is claimed (`confidentialNamespaces` in the scan
  config, a confidential runtime class or the GPU Operator's Kata mode), and
  every result says whether it is configured or reported by the node. They do
  not check attestation. The GPU node rules are experimental. `ordinaryHandlers` names
  runtime handlers of your own that are not confidential.
- Encryption setting checks: Secrets at rest (GPW-320), tenant volumes
  (GPW-321), pod network (GPW-322) and Slurm TLS (GPW-130). They report
  settings that are off, mostly as low. A live scan now also lists
  StorageClasses and PersistentVolumeClaims. A scanner that runs with the old
  ClusterRole exits 3 until `deploy/scanner-rbac.yaml` is applied again.
- `gpuwarden correlate`: joins scheduler, GPU, network and host records.
  Experimental.
- `gpuwarden correlate` can read saved `scontrol` output on Slurm
  (`--scontrol-jobs`, `--scontrol-pids`, with `--gpu-constrained-nodes` and
  `--gpu-index-nodes`) and tell which job was given which GPU, and the agent
  records the Slurm job of each GPU process. Experimental,
  not tried on a live cluster.
- `gpuwarden scan --fabric-dir`: GPW-201 and GPW-202 check saved OpenSM
  partition and subnet manager settings, and `smpquery` P_Key tables, for ports
  that let one tenant reach another. Experimental, not tried on a real fabric.
- `gpuwarden collect-ufm` and `scan --ufm-dir`: read InfiniBand partitions and
  subnet manager settings from NVIDIA UFM with GET requests only, and check
  them with GPW-201 and GPW-202. Experimental, tried on a simulated UFM only.
- `--metrics` on `scan`, `anomaly` and `correlate` writes the result as
  Prometheus metrics, and `gpuwarden exporter` serves that file, for every
  source `scan` reads, InfiniBand files included. Example manifests and alert
  rules are in `deploy/`. Not yet tried on a live cluster.
- `gpuwarden scan --defectdojo` and `--openreports` write the findings as a
  DefectDojo import file and as OpenReports objects. The DefectDojo file is not
  written when rules could not check everything, because a reimport would close
  their findings. Import and reimport were tested with DefectDojo 3.6.200;
  the OpenReports objects have not been applied to a live cluster.
- `pkg/scan`, a Go package to run the Kubernetes and OpenShift rules inside
  another program. The JSON report has a `fingerprint` that names a finding
  across scans, and `unconfirmed` on a finding that may be wrong because some
  input was not read. See [docs/EMBEDDING.md](docs/EMBEDDING.md).
- Downloads for linux and darwin (amd64 and arm64), with signed checksums and
  an SBOM, a multi-arch container image, and a krew manifest so it can run as
  `kubectl gpuwarden`.
- A `--rules` catalogue with no rule for what is scanned makes `scan` exit 2,
  so it can't report "No findings" without having checked anything.
- The license and the third-party notices are in every archive and in the image.

- `scan --dir` trusts nothing the files say about the cluster. It checks every
  namespace, `kube-system` included, and does not guess the platform.
  `--system-namespaces` names the namespaces to leave out of a saved dump, and
  the report lists them as not checked.
- Manifest files are read the way kubectl reads them, so `privileged: yes` and
  objects behind unusual separators are seen. A file with more than one meaning,
  an object with only one of `kind` and `apiVersion`, or a `--namespace` that no
  object is in makes the scan incomplete (exit 3). Files that hold no Kubernetes
  object, such as Helm values or a `Chart.yaml`, are ignored with a note. A JSON
  patch file is not: it makes the scan incomplete.
- Live scans and file scans: a binding to the user
  `system:serviceaccount:<namespace>:<name>` now counts as a binding to that
  service account when GPW-025, GPW-027 and GPW-029 look for tenants that can use
  an OpenShift SCC. It was missed in a ClusterRoleBinding. In a RoleBinding the
  finding now names the namespace of the account. A RoleBinding in a tenant
  namespace to a `kube-system` account written this way is no longer reported,
  the same as when it is written as a ServiceAccount.
- File, namespace and object names with control characters are quoted in the text
  output and in warnings, so a file name cannot start a line in a CI log. `##`,
  which starts a command in some CI systems, is escaped there too. The JSON
  report keeps it as it is.
- `scan --dir --sarif` writes SARIF 2.1.0 for code scanning, with the file and
  line of each object, and `action.yml` runs it in GitHub Actions. An incomplete
  scan says so in the file. The example workflow was tried in a pull request.

### What has been tested

| Part | Tested on | Still open |
|---|---|---|
| Kubernetes and OpenShift rules | Every rule on examples, most of them live on k3s and OKD 4.20 lab clusters | GPU rules on a cluster with GPUs |
| Slurm rules | Saved command output | A live Slurm cluster |
| GPU memory probe | NVIDIA RTX A6000, in Docker | Inside a cluster |
| Shared memory, scratch and network probes | k3s and OKD 4.20 | Managed GPU clouds |
| Unrequested GPU probe | k3s without a GPU, so inconclusive | A cluster with GPUs |
| `agent` | One GPU host | Several GPU nodes, running as a DaemonSet next to a device plugin |
| `correlate` | Synthetic records only | Real records |
| InfiniBand rules | Saved files, and OpenSM on the ibsim simulator | A real fabric |
| `collect-ufm` | A simulated UFM: a local test server with synthetic answers | A real UFM |
| `node-check` | One GPU host without Slurm, read only | Inside Slurm and the other health tools |
| `attest` | Made-up evidence and one published AMD report | A machine with confidential computing on |

### Fixed

- A live scan is incomplete (exit 3) when any list a rule reads is refused,
  and when it can't tell whether the cluster is OpenShift. Neither passes for a
  clean result.
- On OpenShift, a login that can't list namespaces reads only the projects it
  can see. The scan now says so and is incomplete (exit 3), and findings on
  those projects are reported on a Namespace.

### Known limits

- The scanner has not yet read a real GPU node, device plugin or GPU Operator
  ClusterPolicy. Some field names and labels come from vendor documentation.
- InfiniBand settings are read from saved files of upstream OpenSM or through
  NVIDIA UFM, not from other subnet managers. Neither has been tried on a real
  fabric.
- `correlate` misses the slow leak and the paused variant in its own synthetic
  evaluation, and reports a planned agent outage as an attack. See
  [docs/CORRELATE.md](docs/CORRELATE.md).
- GPW-114 has not been tried against a running Slurm controller.
- The dcgm-exporter names were checked on recorded output from 4.8.4 and
  4.10.0 with an idle GPU and no pod labels.
- MIG has not been tested with the agent or the GPU memory probe.
- The lab tests above were run before this release. They were not repeated
  with the published downloads, and installing through krew has not been tried
  against a published release.
- GPUWarden is not in the krew plugin index yet.
