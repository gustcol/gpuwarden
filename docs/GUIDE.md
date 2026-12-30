# GPUWarden guide

Everything the short [README](../README.md) leaves out: options, access rights,
rule details and known limits.

## What it does today

- `gpuwarden scan` works on both Kubernetes and OpenShift. It reads manifests from a directory, or a live
  cluster through `kubectl` or `oc` (read only, auto-detected), and reports settings
  that weaken isolation between tenants: host namespaces, privileged
  containers, host paths, direct GPU device mounts, GPU access that bypasses
  the device plugin, namespaces without network policy or quota, containers
  that can run as root, container runtime sockets, Pod Security Admission
  labels, over-broad admin bindings, and OpenShift SecurityContextConstraints
  that tenants can use. It also reads admission webhooks, the NVIDIA device
  plugin sharing config (time-slicing and MPS) and nodes, and flags webhooks
  that fail open or that a tenant can steer around, GPU sharing between
  tenants, and GPU nodes that run pods of several tenants. It also reports
  missing encryption settings and, where a cluster claims confidential
  computing, checks that claim against the settings (see
  [Confidential computing checks](#confidential-computing-checks)).
- `gpuwarden scan --slurm` does the same kind of check for a Slurm cluster, see
  [Slurm](#slurm) below. It has run on a real Slurm, in a lab without GPUs
  and on two nodes with an A100 each, see
  [What has run on a real Slurm](#what-has-run-on-a-real-slurm).
- `gpuwarden scan --fabric-dir` checks saved InfiniBand partition and subnet
  manager settings, see [InfiniBand](#infiniband) below. It has not run against
  a real fabric.
- `gpuwarden collect-ufm` and `scan --ufm-dir` do the same for a fabric run by
  NVIDIA UFM, see [below](#infiniband-through-nvidia-ufm). They have not run
  against a real UFM.
- `gpuwarden scan --nfs-dir` checks the export list saved from a Linux NFS
  server, see [NFS exports](#nfs-exports) below.
- `gpuwarden scan --libvirt-dir` and `scan --proxmox-dir` check the saved
  settings of the virtual machines on a KVM host, see
  [KVM and Proxmox hosts](#kvm-and-proxmox-hosts). They were tried on made-up
  files only.
- Three more kinds of saved files. `scan --nvlink-dir` checks the NVLink
  partitions of a rack-scale system ([NVLink partitions](#nvlink-partitions)),
  `scan --lustre-dir` the settings of Lustre servers
  ([Lustre servers](#lustre-servers)), and `scan --bluefield-dir` whether a
  BlueField card trusts the host it sits in
  ([BlueField cards](#bluefield-cards)). A scan sees what the saved files say, not what the hardware or
  server does. The BlueField files and the NVLink output were never taken from
  real hardware.
- On GPU sharing, `scan` reports time slicing and MPS between tenants, sharing
  through HAMi, Volcano vGPU or KAI fractions, and Slurm `shard` and `mps`
  GRES. It reads settings. It can't see whether the GPU or driver keeps two
  users apart, which is what `verify b7` tries. GPW-123 is about Slurm shards
  without a device memory limit on 26.11.
- A saved `cgroup.conf` may pull in other files with `Include`, which a
  `--slurm-dir` scan does not read. A setting they can change is left unjudged
  and the scan exits 3 ([Slurm](#slurm)).
- `gpuwarden verify` runs active probes for GPU memory (B1), shared memory
  (B2), scratch (B3), network (B4), GPU access without a request (B5) and the
  GPU metrics exporter (B6). Each has a positive control that must
  leak and an isolated run that must not; a probe whose control fails is
  inconclusive, never a pass. `verify b7` tests two tenants on a time-sliced or
  MPS shared GPU and runs only when named. It fills GPU memory, so it starts
  nothing on a node where another pod holds a GPU unless you pass
  `--allow-busy-gpu`. In one run on one A100, MPS did not
  contain a fault. `verify b8`, also only when named, asks from a tenant pod
  whether the metadata service at `169.254.169.254` can be read, and never
  shows what it returned. Lab only, see [docs/VERIFY.md](VERIFY.md).
- `gpuwarden agent` is a read-only node agent (DaemonSet manifests in
  `deploy/agent/`) that records GPU use per pod as JSON lines, and
  `gpuwarden anomaly` runs a rule and median/MAD model over a recording. See
  [docs/TELEMETRY.md](TELEMETRY.md); tried on one GPU host and on
  Kubernetes with one and with two GPU nodes so far. On a Slurm node without
  Kubernetes, `--slurm-node` records GPU use with no pod known
  ([Slurm nodes](TELEMETRY.md#slurm-nodes)); tried on one Slurm cluster with
  two A100 GPU nodes so far. A device plugin or exporter holds the
  device and requests no GPU. To have such DaemonSet pods listed and not
  reported, declare their namespace with `--platform-namespaces`
  ([what it trusts](TELEMETRY.md#anomaly-model)). Among the rules are
  [idle GPUs](TELEMETRY.md#idle-gpus-anm-008) (ANM-008, reported as waste) and
  [driver faults](TELEMETRY.md#driver-faults-anm-009) (ANM-009).
- `gpuwarden correlate` joins saved scheduler, GPU, network and host records
  offline and runs the cross-layer rules XLR-001 to XLR-006, XLR-007 (stolen
  accounts) and XLR-030 (mining on CPUs) with `--events`, XLR-020 to XLR-022
  with `--rdma`, and XLR-040 on the agent's heartbeat records. A finding
  lists its evidence per layer, and a rule that lacks a layer is reported as
  not evaluated. It has run on synthetic recordings and on job records of a
  real Slurm. GPUWarden has no flow collector of its own (see `flows` below). On Slurm, saved `scontrol -d show job --json` output
  (`--scontrol-jobs`) lets XLR-001 tell which job was given which GPU. That
  has run on a real Slurm with made-up GPU devices. See
  [docs/CORRELATE.md](CORRELATE.md). It takes `--platform-namespaces` too, with
  the same meaning as for `anomaly`. With your own lists it also matches
  mining pools and process names and compares each tenant's GPU allocation
  with the agreed share, see [Operator lists](#operator-lists). The RDMA rules
  read records of `gpuwarden events --from rdma`, see
  [RDMA records](CORRELATE.md#rdma-records). They have run on made-up data
  only.
- To find GPU miners, XLR-002 looks for a flat load, small flows at regular
  intervals, contacts with pools on your lists and processes that start late.
  A small training job with a steady load that pushes to a tracker looks the
  same, so it is rated medium until you name the tracker with `--known-peers`.
  Name only an address that is yours alone: behind a CDN or a hosted service, a
  miner on the same address drops to low too
  ([GPU miners](CORRELATE.md#gpu-miners)). A
  busy GPU that keeps talking to a listed pool is medium also when its load has
  dips, short pods are counted together, and the run exits 3 when a load can't
  be judged. A miner that uses an unlisted pool and varies its load, or runs as
  short pods, is missed. So can one on a shared GPU that the exporter does not
  name. No real miner was tried.
- On a Slurm node without `--scontrol-jobs`, XLR-001 reports a process outside
  every job cgroup that holds a GPU while a job holds the node. It does not say
  whose GPU it was (NVIDIA's daemons at their usual paths get a note instead),
  it can't see a job's process that uses another job's GPU,
  and it judges nothing where Slurm makes no job cgroups
  ([details](CORRELATE.md#a-slurm-node-without-scontrol)). Tried on
  recordings from two nodes with an A100 each.
- `gpuwarden attest` checks an AMD SEV-SNP report and an NVIDIA attestation
  token offline against your own nonce, see
  [Attestation evidence](#attestation-evidence). It has checked real
  SEV-SNP reports and one real NVIDIA token.
- `gpuwarden events` turns saved `sacct` output, Kubernetes objects and audit
  log, SSH logins, process lists, RDMA output and node records into
  [event records](events-schema.md#saved-records). `correlate` reads the jobs
  and logins to look for
  [stolen accounts](CORRELATE.md#stolen-accounts-xlr-007). No rule reads the
  process starts yet. It only knows what is in the files you saved.
  `--from tetragon` reads the JSON export of
  [Cilium Tetragon](events-schema.md#saved-records).
- `gpuwarden flows --from hubble` turns a Cilium Hubble export into contacts
  for `correlate --flows`: who talked to whom, without byte counts. See
  [Hubble input](flows-schema.md#hubble-input).
- `gpuwarden send` delivers the `--ocsf` file of `scan`, `anomaly` or
  `correlate` to an OpenTelemetry collector, Alertmanager or a webhook. It
  sends nothing without a target, and its exit code says whether delivery
  worked, not what was found ([Send findings](#send-findings)).
- `gpuwarden node-check` checks one GPU node for the health check of a
  scheduler, and `gpuwarden controls` shows which published controls a saved
  result is evidence toward ([Controls](#controls)).
- `gpuwarden flows --from netobserv` converts flow logs of the Network
  Observability operator (Kafka or Loki JSON) for `correlate --flows`. Offline
  and read only. It has run on exports of a small lab cluster. Sampled data is
  marked as such and never scaled. See
  [NetObserv input](flows-schema.md#netobserv-input).
- `lab/` holds the manifests and the first probe script for the test bench.

## Run the container image

Each release publishes `ghcr.io/gustcol/gpuwarden`. Its entry point is
`gpuwarden`, so the arguments are the command. To scan the manifests in the
current folder:

```bash
podman run --rm --network none --read-only --cap-drop all \
  -v "$PWD:/w:ro" ghcr.io/gustcol/gpuwarden:v0.6.0 scan --dir /w
```

`docker run` takes the same arguments. On Podman 5.4.2 as root and Podman 4.9.3
rootless, the published image ran `version` and `scan --dir` with no network, a
read-only file system and all capabilities dropped, and so did Docker 29.10.0.
On a host with SELinux you
will likely need `-v "$PWD:/w:ro,Z"`. That option relabels the folder on the
host, and we haven't tested it.

The image runs as user 65532, which has to be able to read the files you mount.
If the scan says `permission denied`, make them readable, or with Docker add
`--user "$(id -u):$(id -g)"`.
The exit codes are those of `scan`. The example writes no report file, because
both the mount and the image's file system are read only.

A Podman container sees a GPU only when you pass it, here with a CDI file from
`nvidia-ctk cdi generate` and `--device nvidia.com/gpu=all`. That worked as root
and rootless on a host with an A100. In a rootless container,
`NVIDIA_VISIBLE_DEVICES=all` alone gave no GPU. Podman 4.9.3 on Ubuntu 24.04 refused the CDI 0.7.0 file of toolkit
1.20.3 (`unresolvable CDI devices`) until it was rewritten as version 0.5.0
without `additionalGids`.

The image holds no `kubectl`, `oc` or `scontrol`, so `scan --live` and
`scan --slurm` don't work in it. See the [Helm chart](INTEGRATIONS.md#helm-chart)
for the image that the scheduled scan needs.

## Quick start

Needs Go 1.24.7 or newer and `make`. A live scan also needs `kubectl` or `oc`.

```
make build
bin/gpuwarden rules
bin/gpuwarden scan --dir test/fixtures/bad
bin/gpuwarden scan --live --json report.json
```

Some rules judge an object against the manifests around it (a namespace
needs its NetworkPolicy and ResourceQuota, a pod its ServiceAccount and
owner). The files in `test/fixtures/` are meant to be scanned as a directory:
scan one file alone and a rule can give a different answer, because the objects
it looks for are not there.

`bin/gpuwarden version`, `--version`, `help`, `-h` and `--help` work as you
expect; the help text goes to stdout and exits 0. With no command at all the
usage goes to stderr and the exit code is 2.

Scan exit codes: 0 clean, 1 a finding is `high` or worse (change with `--fail-on`),
2 the scan could not run (or, with `--dir`, every manifest file failed, or a
`--rules` catalogue holds no rule for what is scanned; the OpenSM and UFM rules
do not count for each other's source), 3 the
scan is incomplete: some rules did not run because their input could not be
read, a Slurm rule could not judge a setting it needs, or `--dir` skipped files it could not read (a dangling symlink, a symlink
that leaves the scanned directory, a malformed file, an object that is not a readable Kubernetes resource such as a `kind` that is not a string or a container list that is not a list, each reported on stderr and
under `skippedInputs` in the JSON), or the input held no Kubernetes objects at all, or no object in the
`--namespace` you named. `--allow-skipped` accepts skipped rules and skipped
files, but an empty input or namespace is always 3, and so is a live scan whose
list of pods was cut short (see [Large clusters](#large-clusters)). Either is 1
when a finding reaches `--fail-on`. Rules skipped only because they name the other platform are
informational and do not change the exit code. `gpuwarden anomaly` uses 3 when
the telemetry file holds no records. `gpuwarden correlate` uses 3 when an input
could not be read in full, or a rule was not evaluated or ran degraded
(`--allow-skipped` accepts that, unless no rule ran at all). `gpuwarden flows`
uses 3 when records could not be judged or are sampled (`--allow-skipped`
accepts that), and when it wrote nothing (always). With `--dir`, symlinks to files and directories are followed only
when they stay inside the scanned directory (a directory already walked is not walked twice), and the directory argument itself may be a symlink.

Version: `make build` stamps `0.7.0-dev+<short commit>` (with `.dirty` when
the tree has local changes), or the tag itself on an exact tag. That string is
what `gpuwarden version` and `tool.version` in the JSON report show.

Useful flags: `--namespace <ns>` reads and reports one namespace (live scans:
it must exist, and it is scanned even if it is a system namespace; with `--dir`
it is only a filter on the files you give, and the scan exits 3 when no object
is in that namespace), `--include-system` also checks system namespaces such as
kube-system (a live scan skips them by default), `--system-namespaces` names
the ones to leave out of a `--dir` scan, `--cli oc|kubectl` forces a CLI. A flag
that a scan would not read, such as `--namespace` with `--slurm-dir`, is refused
with exit 2. If a
kind cannot be read (for example NetworkPolicy), the scan warns, skips the
rules that need it or marks them as run on partial input, and exits 3. An API
the cluster does not have is not a gap. On OpenShift, a login that can't
list namespaces reads the projects it can see; that is incomplete too, unless
`--namespace` names the one you want.

Every pod is checked on its own spec. A finding on a pod, ReplicaSet or Job is
merged into its owner's identical finding only when the owner chain up to it is
verified by uid and the pod spec of both was read and compared. Objects of any
other kind, such as a RayCluster, a RoleBinding or a
NetworkAttachmentDefinition, keep their findings whatever controller they name.
Only a Pod, ReplicaSet, Job or ReplicationController is merged.
A ReplicaSet, Job or ReplicationController has to hold the same pod spec as the
owner's template. A pod
may differ from it in these ways only:

- scheduling: node selector, affinity, tolerations, node name, scheduler,
  priority, topology spread and scheduling gates;
- cpu, memory, ephemeral storage and huge pages, and the pod overhead. A GPU or
  any other device resource, and a resource claim, is not one of them.

What the control plane adds where the template is silent is not a difference:
the node name, priority, pull secrets, the default tolerations, the service
account token volume, what the DaemonSet and StatefulSet controllers set and API
defaults. The token volume is a difference when the template or, where the
template says nothing, the ServiceAccount turns `automountServiceAccountToken`
off. If the ServiceAccount was not read, the pod still merges and the note names
`spec.volumes`.

With `--platform openshift`, what SCC admission fills in is not a difference
either. The SELinux level, the user ID and the `fsGroup` have to be the ones
that the `openshift.io/sa.scc.*` annotations of the namespace give. If they are
not, or the namespace was not read, the pod keeps its findings. On a pod
of an indexed Job it is also the host name `<job>-<index>` and the variable
`JOB_COMPLETION_INDEX`, when the label or annotation it reads holds a number
below `spec.completions` (not where the container has `envFrom`).

The owner's finding then says how many pods differ, names up to five and lists
the fields that differ, without any value. Pods with other resources come first.
This is in `differingPods` in the JSON report, in the result properties in
SARIF, and under the finding in the text and HTML reports. It is not part of the
message or the fingerprint.

A pod with any other difference keeps all its findings, as if it had no owner.
That covers an added, removed or changed container of any kind, its image,
command, arguments, probes, lifecycle, environment and mounts, the volumes, the
security context and any field the scanner does not know. So do labels that
differ from the template's, other than the ones its controller writes, and
annotations that a rule or a container runtime reads, such as a network
attachment, a CDI device or an AppArmor profile.

Other annotations don't stop a merge, because no finding rests on them. The ones
that the control plane and common network plugins write, such as
`k8s.v1.cni.cncf.io/network-status` or `openshift.io/scc`, are ignored. The pod
addresses that Calico and the AWS VPC CNI note are ignored while they match
`status.podIPs`. For any
other annotation that the template lacks or sets differently, the pod counts as
differing and the note names its key, never its value. The list of runtime
annotations can't be complete, so look at these keys if your nodes run software
that acts on annotations of its own.

Expect these findings for each pod on some clusters: a service mesh that injects
a sidecar, a webhook that injects a variable, a volume or a label, an image
rewrite, and the pods of an older rollout. The scanner does not try to work out
which findings an added container shares with the template.

A confirmed finding is not merged into an unconfirmed one, and pods with
ephemeral containers are never merged. What owns the workload does not matter:
the pods of an operator's DaemonSet merge into the DaemonSet, though the scan
does not read the operator's custom resource.

### What a file scan trusts

A file can say anything about the cluster, and whoever opens a pull request
can add a file. So `scan --dir` takes nothing on trust from what it reads:

- It checks every namespace, `kube-system` and the GPU operator's included. A
  privileged pod that a change puts there is still a new privileged pod.
- An SCC object does not make the platform OpenShift. Every rule runs until you
  pass `--platform`.
- The SCCs and role bindings in the files do not clear GPW-012, and
  `status.phase` does not mark a pod as finished.
- Kueue and Volcano queues in the files do not clear GPW-045 or GPW-052. Only a
  GPU ResourceQuota does, or a live scan that finds the queue.

For a saved dump of a real cluster you will want to leave the platform out. Name
it yourself: `--system-namespaces kube-system,kube-public,kube-node-lease,gpu-operator`
(names or globs, comma list, repeatable). A glob such as `kube-*` would also hide
a tenant called `kube-team-a`. Add `--platform openshift` where it applies. The report says
`NOT CHECKED` with the number of resources and the namespaces, and the JSON has
the same under `skippedNamespaces`. This is a flag and not a config key, so a
change to a config file in the scanned repository cannot switch it on. The
service accounts of those namespaces do not count as tenants either, except in
`kube-public` and `kube-node-lease`, where nothing of Kubernetes runs.
`--platform-namespaces` is different: the rules that compare or judge tenants
do not count those namespaces, but they are still checked.

`--config` and `--rules` files are trusted. If they live in the repository you
scan, have changes to them reviewed, or read them from the main branch.

What a clean `--dir` scan does not tell you:

- Grants to service accounts in `kube-system` are not reported, not even
  cluster-admin, because the platform needs such grants. With `--platform
  openshift` the same goes for `openshift` and `openshift-*`. Review changes that
  add one.
- A ResourceQuota, NetworkPolicy or ServiceAccount in the files counts as if it
  were applied. A Cilium policy turns GPW-010 for its namespace into a note.
- Only files ending in `.yaml`, `.yml` or `.json` are read. Other files are not
  listed as skipped.
- The pod rules know Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet,
  ReplicationController, Job, CronJob and DeploymentConfig. A pod template inside
  another kind, such as PodTemplate, a Volcano Job, PyTorchJob, Rollout,
  RayCluster or JobSet, is not checked by them. A live scan sees the pods these
  create.
- A device plugin config is found by the words in a ConfigMap's `data`. One kept
  in `binaryData`, or spelled with YAML escapes, is not recognized.

### YAML that means something else to kubectl

The scanner reads manifests the way kubectl does (`sigs.k8s.io/yaml`), so
`privileged: yes`, `on` and `y` are true, `"yes"` is a string, and a key like `1`
is the string `"1"`. It also cuts a file into documents where kubectl does: at
every line that starts with `---`, before any YAML is read, or into JSON values
when the file starts with `{`. Values and files were compared with
`sigs.k8s.io/yaml` 1.6.0 and `k8s.io/cli-runtime` 0.38.0.

A file is not read, and the scan exits 3, when it has no single meaning: a
repeated key, a merge key (`<<`) after a field it also sets, a map or null as a
key, text after `...`, or text on a separator line. An object may use only the
plain YAML tags: `!!str`, `!!int`, `!!bool`, `!!float`, `!!null`, `!!map`, `!!seq`
and `!!binary`. The same goes for a security field with the wrong type, such as
`privileged: "true"`, for a list item that is not an object, and for an
object with only one of `kind` and `apiVersion`. The reason is under
`skippedInputs`.

A document with neither `kind` nor `apiVersion`, such as a Helm `values.yaml` or a
CI config, is ignored, because kubectl refuses to apply it. So are three files with
only one of the two, known by name and content: a Helm `Chart.yaml`, the
`index.yaml` of a Helm repository, and a `kustomization.yaml`. The scan stays
complete, and it says on stderr and under `ignoredFiles` how many files that were
and names a few. When a key only looks like one of the two (`Kind`, or `kind` with
an invisible character in it), the scan exits 3.

Scan rendered output, not sources: `helm template` or `kustomize build` into a
folder, then `scan --dir` on that folder. A Kustomize patch without a kind is
ignored here and still changes what is applied, and so do patches written inside
a `kustomization.yaml` and Helm values. A JSON patch in a file of its own (a list
with `op` and `path`) gives exit 3. A chart
template is usually not valid YAML before it is rendered, which gives exit 3.

### Demos without a GPU

`make demo` scans the fixtures and runs the anomaly model on synthetic
telemetry, with no cluster. The outputs go to `demo/`. It also runs
`gpuwarden correlate` on one synthetic scenario. `make correlate-eval` scores
the cross-layer rules on all synthetic scenarios.

`make build && lab/kind-demo.sh` creates a throwaway kind cluster, scans it, runs
B2 to B4 and deletes it. It needs kind, kubectl and docker or podman, and never
touches your default kubeconfig.

### Access a live scan needs

`deploy/scanner-rbac.yaml` has a service account and a read-only ClusterRole
(`get` and `list` only) for running `gpuwarden scan --live` from a CI job or a
CronJob. Create the `gpuwarden-system` namespace first
(`deploy/agent/00-namespace.yaml`).

Upgrading: apply `deploy/scanner-rbac.yaml` again. New rules can read new
kinds (GPW-059 to GPW-061 read NetworkAttachmentDefinitions and
MultiNetworkPolicies), and with the old role a scan of a cluster that has them
skips those rules and exits 3. GPW-066 reads the admin network policies of
`policy.networking.k8s.io`. Without that permission, on a cluster that serves
them, it runs, says it is incomplete and the scan exits 3. GPW-067 reads
Services. With the old role the scan exits 3, and applying the current
`deploy/scanner-rbac.yaml` again fixes it. The same goes for
PersistentVolumes (GPW-068) and CSIDrivers (GPW-069). Both are cluster scoped
and only listed. A PersistentVolume can name a Secret, which is never read.
Since 0.3.0 the scan also lists the `Accounting` and `RestApi` objects of the
Slinky operator and the objects of KubeVirt, where they are installed.

### Large clusters

The whole input is held in memory during a scan. In a container `gpuwarden`
reads the memory limit (cgroup v2) and aims to stay under three quarters of it.
This is a goal for Go's garbage collector, not a hard stop: a cluster that does
not fit can still get the scan killed (exit code 137), and then there is no
report. `GOMEMLIMIT` replaces the goal if you set it. With cgroup v1 nothing is
read, so set `GOMEMLIMIT` yourself.

A live scan reads pods, Jobs, ReplicaSets and ConfigMaps 500 at a time with
`kubectl get --raw`, so `kubectl` never holds a whole list. Two cases read a
kind in one `get` call instead, which needs far more memory, and say so on
stderr:

- The server URL in the kubeconfig has a path, as behind some proxies. `kubectl`
  before 1.34 drops that path from a `--raw` request and would ask another
  server.
- `--raw` itself does not work: the CLI does not know the flag, the API path is
  not found, or the answer is not a list.

A refused or failed first page is reported as it is, without a second try in one
call. If a later page fails, or a page does not say clearly whether more
follows, nothing of that kind is used and the kind counts as not read. A page
token that expired starts the list again, once. All paged reads of a scan share
nine minutes, and the kinds that are left when they are used up count as not
read. When the pods are lost in one of these ways after their first page, or for
lack of time, the other kinds are still judged and reported, the reports say
that the pods are missing, and the scan never exits 0, also not with
`--allow-skipped`.

Measured live as the chart's CronJob, with 1 CPU and kubectl 1.35.12, against
Kubernetes 1.36.4. The nodes were fake ones made by
[kwok](https://kwok.sigs.k8s.io/) 0.8.0, with 100 pods in each namespace. Time
and memory are of the whole pod:

| Running pods | Nodes | Memory limit | Time | Peak memory | Result |
|---|---|---|---|---|---|
| 20,000 | 800 | 1 GiB | 40 s | 799 MiB | finished |
| 25,000 | 1,000 | 1 GiB | 103 and 105 s | 810 to 813 MiB | finished, every kind read |
| 30,000 | 1,600 | 1 GiB | | 891 MiB | stopped by the 900 s deadline of the Job |
| 40,000 | 1,600 | 1 GiB | | 1 GiB | killed (137) |
| 40,000 | 1,600 | 1 GiB | | 968 MiB | the list of pods expired before its end |
| 40,000 | 1,600 | 2 GiB | 63 s | 1.6 GiB | finished |

The 20,000, 30,000 and 40,000 pod rows were measured with an earlier build of
this change. The run whose list of pods expired would now start the list again
once.

The 25,000 pod runs read about 36,600 resources in all. Before lists were read
in pages, a scan of 20,000 pods with 1 GiB was killed after 11 seconds, and one
of 5,000 pods already peaked at 851 MiB.

So the default of 1 GiB (`scan.resources`) is enough for about 25,000 pods like
these. Past that the garbage collector runs all the time, and the scan gets slow
before it gets killed. Set `scan.resources.limits.memory=2Gi` for 40,000. Real
pods are often larger than these, and findings take memory too, so your numbers
will differ. Most times come from single runs on a busy machine.

On saved files of made-up pods, which are smaller than what an API server
returns, the 0.3.1 image with one CPU took 19 s for 10,000 pods and 44 s for
40,000 with 1 GiB, and 29 s for 40,000 with 2 GiB.

### SARIF for code scanning

```
bin/gpuwarden scan --dir deploy --sarif gpuwarden.sarif
```

`--dir` must be inside a git repository, since file paths in the output are
relative to its root. The exit codes are the same as without `--sarif`. If the
file cannot be written the exit code is 2. The severity mapping, how incomplete
scans are marked, the limits and a GitHub Actions workflow are in
[INTEGRATIONS.md](INTEGRATIONS.md#sarif-output).

### OCSF events

```
bin/gpuwarden scan --dir deploy --ocsf gpuwarden.jsonl
```

`scan`, `anomaly` and `correlate` take `--ocsf <file>` and write OCSF 1.3.0
events, one per line. What was not judged is in the file and is never a pass.
The command removes an OCSF file of an earlier run before it starts, and leaves
any other file alone (exit 2). The fields and the severity mapping are in
[INTEGRATIONS.md](INTEGRATIONS.md#ocsf-output).

### Send findings

```
bin/gpuwarden scan --dir deploy --ocsf findings.jsonl
bin/gpuwarden send --in findings.jsonl --alertmanager https://alertmanager.example.com
```

`send` delivers the file of `--ocsf` to an OpenTelemetry collector (`--otlp`),
Alertmanager (`--alertmanager`) or a webhook (`--webhook`). Nothing is sent
without a target. Its exit code is about delivery, so keep the one of the scan.
See [Sending findings](INTEGRATIONS.md#sending-findings).

### HTML report

```
bin/gpuwarden scan --dir test/fixtures/bad --json report.json --html report.html
bin/gpuwarden report --from report.json --html report.html
bin/gpuwarden report --from report.json --verify verify.json --html report.html
```

The page lists the GPU nodes (product, count, sharing mode, tenant namespaces)
when the scan found any. With `--verify` it adds the probe results from a
`gpuwarden verify --json` file.

`--html` writes one self-contained page you can open offline or print: summary
by severity, bar charts, skipped rules (a "not collected" rule means the scan is
incomplete, so it is shown first), findings grouped by tenant namespace and
severity, and the rule catalogue. It has no external requests and the report
reads fine without JavaScript; the only script is a small inline one that adds
the findings filter box, and without it the box stays hidden. It is a view of the same report model as the JSON, and
`gpuwarden report` refuses any `schemaVersion` other than `"1"`. The JSON report
is the stable contract; the HTML layout can change between releases, so do not
parse it.

### Controls

```
bin/gpuwarden controls --results report.json --verify verify.json
```

For each published control in the map, this lists the findings that speak
against it, the rules and probes that ran and found nothing, and those that
were skipped, partial or not run. It is evidence for the objects scanned on one
day, not a statement about the control.

`--framework nis2,c5` shows points of the NIS2 Implementing Regulation and
criteria of BSI C5:2026 in place of NIST. `secnumcloud` shows requirements of
ANSSI SecNumCloud 3.2, and `dora` provisions of DORA and of its Delegated
Regulation (EU) 2024/1774. `iso27001` adds the ISO/IEC 27001:2022 identifiers
that NIST's crosswalk lists, `fedramp20x` the FedRAMP 20x Key Security
Indicators that FedRAMP relates to each SP 800-53 control, and `all` shows
everything. See [CONTROLS.md](CONTROLS.md).

### Prometheus metrics and alerts

```
bin/gpuwarden scan --dir test/fixtures/bad --metrics gpuwarden_scan.prom
bin/gpuwarden exporter --file gpuwarden_scan.prom --listen 127.0.0.1:9403
```

`anomaly` and `correlate` take `--metrics` too. The file holds rule ids,
severities and counts, and says when a run was incomplete or failed. Namespace
names are added only with `--metrics-namespaces`, which shows them to anyone who
can read the metrics. Manifests, alert rules and limits are in
[INTEGRATIONS.md](INTEGRATIONS.md#prometheus-output), and there is a
[Grafana dashboard](INTEGRATIONS.md#grafana-dashboard). The exporter and the
dashboard ran on a lab cluster. The alerts have not.

### Choosing the cluster

`scan --live` and `verify` use whatever your kubeconfig points at, which is
easy to get wrong with several clusters. Name it instead:

```
bin/gpuwarden scan --live --kubeconfig ~/.kube/lab.yaml --context lab
```

Both flags go to `kubectl` or `oc` on every call. Before the first cluster
call, gpuwarden prints the CLI, the kubeconfig (or "from environment"), the
context and the API server URL to stderr, and the JSON report records the
context and server under `scope.cluster`. `gpuwarden verify` creates privileged
pods, so it refuses to run unless you pass `--context` or `--yes`.

### Scan config and profiles

`--config gpuwarden.yaml` sets the things you would otherwise repeat on every
run. See [docs/gpuwarden.example.yaml](gpuwarden.example.yaml).

```
platformNamespaces: [cert-manager, kyverno]   # not tenants
tenantNamespaces: ["team-*", ml-prod]         # when set, only these are tenants
                                              # (rules about one namespace still check the others)
gpuDrivers: [gpu.nvidia.com]                  # extra DRA drivers that count as GPUs, see GPW-009
tenantLabel: capsule.clastix.io/tenant        # namespaces with one value are one tenant
tenantMap: tenants.yaml                       # the same by name, next to this file
confidentialNamespaces: [medical-records]     # meant to run confidential workloads
confidentialHandlers: [my-tee-handler]        # extra confidential RuntimeClass handlers
ordinaryHandlers: [my-sandbox]                # handlers of yours that are not confidential
failOn: medium                                # low | medium | high | critical
```

Unknown or duplicate keys are errors. Flags override the file for `--fail-on`;
namespace lists from the profile, the file and `--platform-namespaces` are
combined. `--profile nebius-mk8s|soperator|openshift|k3s` adds a small preset
of platform namespaces (the nebius-mk8s and soperator lists are placeholders
until the first lab scan). The effective values are written to `scope` in the
JSON report.

See [docs/LAB.md](LAB.md) for the first run in a lab cluster.

### Tenants with several namespaces

The scan takes every namespace for a tenant of its own. Capsule, Kubeflow,
Rancher projects and the like give one tenant several namespaces, and the rules
then report a team for sharing with itself. You can say how namespaces group,
with a label key, a tenant map, or both. The scan never does it on its own.

```
gpuwarden scan --live --tenant-label capsule.clastix.io/tenant \
  --platform-namespaces capsule-system
gpuwarden scan --dir manifests --tenant-map tenants.yaml
```

A tenant map lists namespaces by name:

```
namespaces:
  red-training: red
  red-serving: red
platform: [monitoring]     # counted like --platform-namespaces
accounts: {}               # Slurm accounts, not used by scan
```

Grouping changes who counts as "another tenant" for GPW-035 to 038, 048, 058,
059, 065, 068, 091 and 092. A finding that is still reported keeps its fingerprint and
reads the same as without grouping, except that GPW-068 leaves the volumes of
the same tenant out of its message. Every other rule stays per namespace. For
example, a service account of `red-training` with power over `red-serving` is
still reported.

A label removes findings, so the scan uses it only when it can tell that
tenants cannot write it:

- Only with `--live`. Anyone who writes a manifest can write its labels, so a
  `--dir` scan takes no notice of them. Use a tenant map there.
- Not with `--namespace`, and not when the Namespace objects could not be read.
- With `capsule.clastix.io/tenant`, Capsule's webhooks
  `namespaces.validating.projectcapsule.dev` and
  `namespaces.mutating.projectcapsule.dev` must both be there, with
  `failurePolicy: Fail`, no selector, no match condition, rules for creating
  and updating namespaces, and a service in a platform namespace. Name
  Capsule's own namespace with `--platform-namespaces`. A namespace also needs
  the ownerReference to its Capsule Tenant, with the same name. This follows
  Capsule v0.16.1. Capsule administrators can move a namespace between tenants,
  and the scan does not read who they are. Releases with other webhook names
  are not grouped.
- With any other key, the scan reads RBAC.

With either kind of key, the label is used only if no possible tenant can write
it or get the power to. The scan does not keep a list of dangerous powers. It
asks the opposite: everything such a subject may do outside its own namespaces
must be on a short list of what is known to be harmless. Anything else counts,
including a custom resource the scan has never heard of, a subresource, a
wildcard or a role it can't read.

- A "possible tenant" is a service account outside the platform namespaces, a
  broad group, or a user or group the scan can't place.
- Harmless anywhere: reading a few objects that hold no credentials (such as
  namespaces, nodes and storage classes), and what clusters give every user by
  default, such as self subject reviews and OpenShift project requests. On
  OpenShift, so is what every user may read in the `openshift` namespace.
- A grant cluster wide or in a platform namespace such as `kube-system` that
  goes further refuses the label.
- A RoleBinding in a tenant namespace only reaches that namespace, so it keeps
  that one apart. There the subject may read anything and change what the
  default `admin` and `edit` roles change, including what cert-manager adds to
  them. `escalate`, `bind`, changing the namespace object and resources the
  scan doesn't know, such as other custom resources, keep it apart. A service
  account of another namespace gets only the "harmless anywhere" list.
- With Capsule's key, creating, changing and deleting namespaces is left to the
  webhooks, and only cluster wide and platform grants are judged.

The reason in the report names the subjects, up to ten, and what each may do.
There are two ways out. The first is to declare what belongs to the platform.
`--platform-namespaces` covers service accounts; operators such as
cert-manager, the GPU operator or the Prometheus operator need it.
`--platform-subjects` covers users and groups, as `User:name` or `Group:name`
(`platformSubjects` in a config file). k3s needs it, because parts of its
control plane sign in as `kube-apiserver` and
`k3s-cloud-controller-manager`:

```
gpuwarden scan --live --tenant-label example.com/tenant \
  --platform-namespaces gpu-operator,cert-manager \
  --platform-subjects User:kube-apiserver,User:k3s-cloud-controller-manager
```

The refusal names up to ten subjects with their grants and writes out the
values for those. With more, declare them and scan again. It never suggests a
namespace that carries the label, is in the tenant map or in
`tenantNamespaces`, nor a user or group that a RoleBinding names in one of
them. The scan can miss that a name is a tenant's, so check each one first. A declared name
is trusted wherever a binding names it, so declare it only if no tenant can sign
in with it, and keep your identity provider from handing it out. Names are
exact. Wildcards, `system:authenticated` and the other names that stand for
everyone or for all service accounts are refused. The flag splits at commas, so
put a name with a comma in the config file. The declaration changes no other
rule.

A grant to every user can't be declared away. The second way out covers it:
group the namespaces with `--tenant-map`, which does not depend on RBAC.

What to expect with a key of your own and `admin` or `edit` bound in the tenant
namespaces, once the operator's namespace is declared. This comes from the
published manifests of each project, not from running clusters. Versions and
install options change their roles.

| Installed | Plain label |
| --- | --- |
| Kubernetes defaults, cert-manager, GPU Operator, Prometheus Operator, Kueue, Argo CD | groups |
| OpenShift's bootstrap roles and default project bindings | groups |
| Argo Workflows, External Secrets, Knative, OLM, kube-prometheus-stack with role aggregation on | every namespace is kept apart |
| Tekton | refused |

The "kept apart" rows add their custom resources to `admin` and `edit`. A real
OpenShift cluster usually runs OLM, so expect that row there. Tekton lets every
user read ConfigMaps in its own namespace. For all of these, use
`--tenant-map`, or Capsule's key if Capsule manages the tenants; with Capsule
only the Tekton kind of grant still refuses it.

Two kinds of names are trusted. Any user or group bound to `cluster-admin`, or
to every verb on every resource, is an administrator everywhere, even if it is
a group that tenants can join. And a user or group whose name starts with
`system:` is taken to be part of Kubernetes, so your identity provider must not
hand out such names.

Two limits come with trusting what the default roles allow. Where Pod Security
does not stop privileged pods, `edit` in one namespace is enough to take over a
node and read the tokens of platform pods on it, and the label with them. And a
cert-manager `Certificate` can name a `ClusterIssuer`, which matters if the
cluster accepts that CA for logins. Check both before you rely on a label.

The plain label has run on a live k3s v1.35.12 with the GPU Operator. Without
the two users above it was refused, and with them two labeled namespaces were
grouped into one tenant.

Capsule v0.16.1 has run on Kubernetes 1.35.8 in kind, with two tenants, one of
them with two namespaces that their owner created. The label and a tenant map
both grouped the two, and the other tenant was still reported. A tenant owner
who changed the label of an own namespace got it back, and Capsule's webhooks
refused the other tries to move a namespace from one tenant to another, or into
one. So did they for a service account that may patch every namespace. The scan
used the label once Capsule's namespace was declared as platform and, on
kubeadm clusters such as kind, `User:kube-apiserver-kubelet-client` too.
Capsule's administrators were not tried.

The scan can't see everything that writes a label. Access outside RBAC (cloud
IAM, an authorization webhook) is invisible to it, and so is who wrote the label
in the past, before a grant was removed. Nor does it see what a controller or an
admission policy copies into the label from something a tenant writes. Check
that yourself before you choose a key.

A tenant map trusts names. If a listed namespace is deleted and someone else
creates one with the same name, it is grouped as before.

A namespace without the label, or not in the map, is a tenant of its own. So is
one where the label and the map disagree. The text output and
`scope.tenantGrouping` in the JSON report say which namespaces were grouped,
which were kept apart and why, and why a label was not used. They also list map
entries that match no tenant namespace, and count by rule the findings that
grouping removed. A comparison with a baseline shows those as gone, so read the
counts before you take them for fixed. `correlate` does not read the tenant map
yet.

## Operator lists

`gpuwarden correlate --lists <file>` reads lists that you write: mining pool
endpoints, names of mining programs and the GPU share agreed with each tenant.
GPUWarden ships no list, downloads none and resolves no name. It is meant to
find crypto miners and tenants that use more than agreed on your own cluster.
This has only run on synthetic recordings.

```
gpuwarden correlate --telemetry agent.jsonl --flows flows.jsonl \
  --sacct sacct-2026-03-02.txt --lists lists.yaml --platform-namespaces gpu-operator
```

The `sacct` file comes from the export script, see
[The sacct file](#the-sacct-file).

[docs/lists.example.yaml](lists.example.yaml) holds documentation addresses
only:

```yaml
pools:
  - 203.0.113.50:3333        # one address and port
  - 198.51.100.128/25        # a block, any port
  - "[2001:db8::10]:4444"    # IPv6 with a port
  - pool.example.com         # a name
processes:
  - xmrig
  - /opt/example/bin/worker
gpuShares:
  window: 24h                # 1h to 744h, default 24h
  tenants:
    tenant-a: 8              # a namespace or a Slurm account
    acct-b: 2.5
  marginPercent: 10          # optional, 0 to 100, see GPU share
  tenantMarginPercent:       # optional, per tenant, over the default
    acct-b: 0
```

The three keys are optional, but a file needs at least one, and a key that is
there needs at least one entry. `--lists` may be given more than once: pool
and process entries add up, and `gpuShares` must be in one file. A missing
file, a file that is not a regular file or is over 4 MiB, an unknown or
repeated key, a wrong type, a tenant listed twice, a share below 0 or above
1,000,000 and a malformed entry are errors. They name the file, and the line
where there is one, and the command exits 2 without reading anything else. A
message never quotes a line of a file that is not valid YAML. A share is a
plain decimal such as `8` or `2.5`. Forms such as `010`, `0x10` or `1_000` are
refused, because they are easy to read wrong. A margin is written the same way.
A margin below 0 or above 100, or one for a tenant that has no share, is an
error too.

### Pool entries

An entry is an address, a block in CIDR form or a host name, each with an
optional port. Put an IPv6 address or block in brackets to give it a port.
Without brackets `2001:db8::1:4444` is one address, and because it looks like
an address and a port it draws a warning. A
block of length 0 is only accepted with a port, so `0.0.0.0/0:3333` is how to
list a port alone. URLs and wildcards are refused.

An entry is compared with the `peer` and `peerPort` of every flow record,
inside the cluster or outside. An entry with a port matches only that port.
**A name matches only a flow record whose `peer` is that name.** Names are not
resolved, and `gpuwarden flows --from netobserv` writes addresses only, so
with converted NetObserv data name entries match nothing. The rule says so in
a note. Names are compared without letter case or a trailing dot, and
subdomains do not match.

### Process entries

An entry is a name or an absolute path. There are no patterns.

- A path must equal the `exe` of the record, letter case included.
- A name must equal the whole `comm`, or the file name of `exe`, whatever the
  letter case.
- The kernel keeps 15 bytes of a process name
  ([proc_pid_comm(5)](https://man7.org/linux/man-pages/man5/proc_pid_comm.5.html)).
  A `comm` of exactly 15 bytes therefore also matches a longer entry that
  starts with it, and the finding says that only the start was compared.
- The ` (deleted)` that the kernel appends to the `exe` of a removed file
  ([proc_pid_exe(5)](https://man7.org/linux/man-pages/man5/proc_pid_exe.5.html))
  is ignored.

**Do not list interpreters.** `python3`, `bash`, `sh`, `java`, `node`, `perl`,
`ruby` and their like run ordinary training. Such an entry, as a bare name or
a path in `/usr/bin`, `/bin` or `/usr/local/bin`, is taken with a warning, and
a match on it does not count toward the severity. It is used only when nothing
else about the process is listed, so a tenant cannot weaken a match by naming
its program `python3`. An exact path in another folder counts in full.

A listed process must show up in `--min-rounds` rounds (default 3) of one
workload. The rounds of all listed names count together, so changing from one
listed name to another does not reset the count.

**A tenant can rename any program, and pools change their addresses. A run
with no match proves nothing.** The lists only see processes that hold an
NVIDIA device, so a miner that uses the CPU alone is not seen.

### What a match gives

Matches go into XLR-002. Pool matches are network evidence and process matches
are host evidence. A match is added to a finding of the same workload that
overlaps it in time, and otherwise makes a finding of its own. Severity
follows the usual rule:

| What there is | Severity |
|---|---|
| a listed pool or a listed process, alone | low |
| two layers, such as a listed pool and a listed process, or a listed pool and [a busy GPU](CORRELATE.md#gpu-miners) | medium |
| three layers | high |

A list never removes or lowers a finding. `--known-peers` and `--host-allow`
do not apply to the lists. A pool that is also in `--known-peers` still counts,
and a note says that the two disagree.

A finding about a node, not a pod, names a Slurm job and its account only from
records that carry a name, and only when nothing in them or in the `sacct`
output leaves room for another owner. Two kinds of record carry a name:

- a matching process, which is in the cgroup of one job (`slurmJob` of the agent
  record). A daemon, a login process or a process of no job leaves the finding
  without a name;
- a listed flow. It has only a node and a time, so it names a job only on a node
  without pods (a pod on the host network looks the same), when the period of
  the `sacct` output covers it, and when every listed flow record of the finding
  fits one job, to the end of its duration, give or take the allowed clock skew
  of 30 seconds. A job shown as running counts up to the stated end. Each
  listed peer also needs a record that begins inside that job by the times in
  `sacct`.

When another job fits one of the records within the skew too, the name needs
more. No other of those jobs may have run beside the named one, and each listed
peer needs a record that begins more than 31 seconds inside it, away from both
its start and its end: the skew, and the fraction of a second that `sacct` cuts
off. A note says how many records may be another job's.

A job beyond an end of the stated `sacct` period is not in the file. So a record
within 31 seconds of such an end counts like one another job fits, and the
record that carries the name has to be more than 31 seconds inside both the job
and the period. A miner whose only contacts lie in the last 31 seconds of the
period therefore gets no job name, and the same goes for the first 31 seconds.

What this means in practice:

- Where a peer was reached only within 31 seconds of the start or end of a job,
  and no other job fits, the job is named and a note says that a clock
  difference could put the contact outside any job. The same note goes with a
  tenant named from several of its jobs.
- A job shorter than about a minute can't be named from listed flows while
  another job ran within 30 seconds of it. The finding stays.
- The same goes for one long connection that begins in a job's first 30
  seconds, right after another job.
- A contact that is only in the 30 seconds before a job starts or after it ends
  names no job and no tenant.
- A finding that names no job is not joined with the flat load of that job. The
  load is then only a note, and what would be a medium finding is a low one, so
  a run with `--fail-on medium` may no longer fail for it.

One limit: a listed flow does not say which process sent it. A process that
outlives its job and reaches a listed pool during the next job puts the next
job's name on the finding, when no record of the process itself is there.

A second limit: the names need clocks that agree within 30 seconds and a `sacct`
output that lists every job of that time. If a clock is further off, or a job is
missing, a contact can be put on the job before or after, and not always with a
note.

When a finding has both kinds and the listed flows can be placed, they have to
agree. A process of one job and listed flows of another name nobody. When the
listed flows cannot be placed at all (no stated period, pods on the node, two
jobs on it at once, a record that runs from the process's job into the next
one), the process names its job, and a note says that the listed flows are not
attributed.

That does not hold when one of those records cannot be the process's job: the
`sacct` output covers the whole of it, on a node without pods, and the job of
the process is not among those that held the node then. One other job, several
or none at all make no difference, and nobody is named. The allowed clock skew
widens each job at both ends first.

Small flows at regular intervals to a peer that is not listed carry no name. A
time daemon, a monitoring agent or a license client on the node makes the same
pattern. A finding that has only these stays unnamed, and a note says which job
held the node then. Next to a listed flow or a process they are not judged at
all. They stay in the finding's evidence, window and severity, and a note says
that they may come from the node itself or from another job. When the severity
is higher only because of them, the note says that too.

A poll like that can still cost a name. It can join listed matches that are
hours apart into one finding, and all of them are then judged together. Matches
in different jobs of different accounts then name nobody.

The name covers the records it rests on and nothing else in the finding. The
window can be much longer, so when the finding holds other records the note
gives the time those records span. A named finding shows a peer only when it is
one of the listed flows the name rests on.

Processes seen in several jobs of one tenant on a node name the tenant and no
job. So do listed flows that lie in jobs of one tenant that followed one
another, when each record fits one of them, no other tenant held the node in
between, and each listed peer has a record that begins inside one of them.

Otherwise job and tenant are left empty and the finding says why.

A workload gets evidence of its own for its first 10 listed endpoints. Matches
on further ones are summed up.

A finding shows the list entry, its file and line, and the same short process
name that other findings show. It does not print the executable path, which
can hold a user name.

### The sacct file

A `sacct` file cannot show what it leaves out: jobs that ended before the
period, earlier runs of requeued jobs, jobs of other users. GPUWarden has to be
told how the file was made. The export script says it in the file.

**Install** it on a host where `sacct` works. It needs `bash`, GNU `date`,
`sha256sum`, `awk`, `find`, `stat`, `realpath` and `ln`, and `sdiag` next to
`sacct`.

```
install -m 0755 deploy/slurm/gpuwarden-sacct-export.sh /usr/local/sbin/
install -m 0644 deploy/slurm/gpuwarden-sacct-export.service \
  deploy/slurm/gpuwarden-sacct-export.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now gpuwarden-sacct-export.timer
systemctl start gpuwarden-sacct-export.service    # the first export, now
```

With cron instead, make the directory first. Any minute will do:

```
install -d -m 0700 /var/lib/gpuwarden/sacct
```

```
20 * * * * /usr/local/sbin/gpuwarden-sacct-export.sh -o /var/lib/gpuwarden/sacct
```

Cron and systemd start with a short `PATH`. When Slurm is installed somewhere
else, say where: a `PATH=/opt/slurm/bin:/usr/bin:/bin` line in the crontab, or
`Environment=PATH=...` in `systemctl edit gpuwarden-sacct-export.service`.

**Read** the days you want. No other flag is needed:

```
gpuwarden correlate --sacct sacct-2026-03-01.txt --sacct sacct-2026-03-02.txt \
  --telemetry agent.jsonl --flows flows.jsonl --lists lists.yaml \
  --platform-namespaces gpu-operator
```

What the script does:

- One file per UTC day, `sacct-<day>.txt`, midnight to midnight, so daylight
  saving changes nothing. `sacct` lists a job from the time it became eligible,
  so a job that was eligible before midnight is in the earlier day's export
  even if it started after midnight. A day is written a quarter of an hour after it ends
  at the earliest. Each run looks at the last 7 days (`-n`) and writes the ones
  that are missing, so a missed run is made up.
- It runs `sacct -a -D -X -P --local` with `TZ=UTC`, and asks for `Cluster`
  and `Restarts` when this Slurm has them. It does not export job names.
- The file starts with a line that states the period, the save time and the
  flags, and ends with a count and a sum of its rows. It is written under
  another name first, with mode 0600, then linked to its name, and never
  written again. So the directory needs a file system with hard links, and of
  two runs at once the first keeps its file. To export a day
  again, delete its file.
- The directory and everything above it must belong to root or the user that
  runs the script, without write access for group or others. A sticky
  directory above it, such as `/tmp`, is accepted. The path may not go through
  a symbolic link. A file of that name that is not a plain file of this user is
  an error.
- `correlate` reads the times of such a file as UTC, whatever `--sacct-tz`
  says. A file that was cut, joined or edited is an error and the run is
  incomplete. The sum catches mistakes, not someone who means to forge a file.
  Once a run sees two clusters, in the `Cluster` column of any `sacct` file or
  in the `scontrol` output, no job of any `sacct` file is used, whichever file
  came first. The same goes for a `sacct` file without the column next to one
  with it, because nothing says both are of one cluster.
- Before it exports, it reads `DBD Agent queue size` from `sdiag`
  ([manual](https://slurm.schedmd.com/sdiag.html)): what `slurmctld` has not
  sent to `slurmdbd` yet is not in `sacct`. It waits up to five minutes for the
  queue to drain and then gives up until the next run. When `sdiag` cannot be
  read it exports all the same and writes that into the file.
- It does not write a day that `PurgeJobAfter` of `slurmdbd.conf` may already
  have removed jobs from. That is an error only for the newest day.
- It exits 3 when Slurm fails or is not ready (`slurmdbd` that cannot be
  reached included), 4 when a file or the directory
  cannot be used and 5 when the user may not see all jobs. Cron mails the
  message, systemd marks the unit as failed.

**Who can run it.** With `PrivateData=jobs` in `slurmdbd.conf`, `sacct -a`
lists only the caller's own jobs, and those of accounts it coordinates, without
a word. Root, `SlurmUser` and users with `AdminLevel` `Operator` or
`Administrator` see everything
([slurmdbd.conf](https://slurm.schedmd.com/slurmdbd.conf.html#OPT_PrivateData)).
The script reads the setting with `sacctmgr show configuration` and stops with
exit 5 when the user is none of these. An operator account is enough:
`sacctmgr modify user <name> set adminlevel=Operator`.

**What stays yours to check.**

- A job can reach `slurmdbd` after the export was saved, for example after an
  outage or a queue that nobody could check. The report says when each export
  was saved, also next to a name that rests on it. After a `slurmdbd` outage,
  delete the files of the days it touched and export them again (`-n` reaches
  further back).
- Jobs that are gone and still shown as running count against their tenant.
  `sacctmgr show runawayjobs`
  ([manual](https://slurm.schedmd.com/sacctmgr.html#OPT_RunawayJobs)) lists
  them and offers to close them. A finding says when it rests on a job shown as
  running. After closing them, delete the files of the days since the oldest of
  them started and export those again.
- One export covers one cluster, the one of the host it runs on. Give
  `correlate` the files of the cluster whose nodes you are looking at.
- Telemetry that runs past midnight needs the export of that day too. It is
  there a quarter of an hour after the day ends. Until then, cut the telemetry
  at the end of the last export. The report says so.

#### By hand

```
TZ=UTC sacct -a -D -X -P -S 2026-03-02T06:00:00 -E 2026-03-02T18:00:00 \
  -o JobID,User,Account,Partition,State,Start,End,NodeList,AllocTRES,Cluster > sacct.txt

gpuwarden correlate --sacct sacct.txt \
  --sacct-span 2026-03-02T06:00:00/2026-03-02T18:00:00 ...
```

`--sacct-span` is your statement that the file is complete from `-S` to `-E`
(every job of every user, account and partition, no `-s`), was made with `-D`
and was saved at or after `-E`. The report says that it rests on this.

- Write one export per file and never append to one. Two exports in one file
  can look as if `-D` had been used.
- Times are `YYYY-MM-DDTHH:MM:SS` or `YYYY-MM-DD` (midnight), read in
  `--sacct-tz` like the file. `TZ=UTC` avoids the question of which zone
  `sacct` reads `-S` and `-E` in. An end in the future is refused.
- Give one `--sacct-span` for each file made by hand, in the same order. The
  holes between periods may add up to 1% of the window. For a file of the
  script none is needed, and one that differs from its header is refused.
- A file whose modification time is before the end is refused. A copy can set
  that time anew, so it only catches mistakes.
- A requeued job with one run, in a file where no job has two, means that `-D`
  may be missing: a warning is printed, no job is named from `sacct` alone and
  no tenant is judged to be within its share. A requeue is seen by the state
  `REQUEUED` or the `Restarts` column (Slurm 25.05 or later).
- One run covers one cluster, so do not use `-L` or `-M` to list several. Keep
  `Cluster` in `-o`: a file without it cannot be read next to an export.
- A job may start after `-E`, because `sacct` selects on the time it became
  eligible. It draws a warning and nothing of it counts.

Without a stated period, from a header or from `--sacct-span`, no job is named
from `sacct` alone and no tenant is judged to be within its share. Use over the
share is still reported. That the file holds no job for a node or a GPU is not
evidence then either: XLR-001 and XLR-003 still report what they see, say so in
a note, and rate it without the scheduler layer.

### GPU share (XLR-006)

XLR-006 is about use above what was agreed. It is not a sign of an attack, it
is rated low, and it runs only when the lists hold `gpuShares`.

**What is measured.** The average number of GPUs allocated to a tenant over
the window: GPU-hours divided by the length of the window. The window ends at
the last pod round, `sacct` time or stated end of the period, and no `sacct`
time counts past that end. A job shown as still running counts up to the end of
its file's period, or without one up to the last time in the file. The
report says which window was judged; check it, because a mistyped year moves
it. Quiet days at the end of a stated period count too: with `--sacct-span` or
exports that reach past the last record, only the last window before that end
is judged. A pod counts its GPU request for as long as
the inventory lists it. A Slurm job counts the GPUs of `AllocTRES` from start
to end. This is what was allocated, not what was computed on. A tenant is over
its share when the average is above the number.

**The margin.** You can state how far over the share you accept, in percent of
the share: `marginPercent` for every tenant and `tenantMarginPercent` for single
tenants, which wins over the default. With a share of 8 and a margin of 10, an
average of 8.8 GPUs is not reported and anything above it is. The finding states
the share, the margin and the number it was held against, and a note names the
tenants that are over their share but within the margin, each with its average.
When records are missing the note says the average is at least that. Without either key
there is no margin, and anything above the share is reported. A share of 0 stays
0 with any margin.

A namespace and a Slurm account with the same name are one tenant here: their
GPUs are added, and the finding or a note says so.

**When a tenant is within its share.** Missing records can only make the sum
smaller. So a tenant over its share in what was read is reported, whatever is
missing, and the finding says the average is a lower bound. A tenant within its
share, or within its margin, is judged only when nothing is missing. Otherwise it is listed as not
judged, the rule is `degraded` and the run exits 3. It is not judged when:

- a node with a pod inventory does not cover the window (up to 1% may be
  missing, or one gap XLR-005 would accept, and never more than 5%);
- a node in the telemetry has no pod inventory and is not in `--slurm-nodes`,
  even if Slurm jobs ran on it;
- flow records show a pod, outside `--platform-tenants`, on a node without a
  pod inventory;
- flow records without a pod come from a node that no other record names and
  that is not in `--slurm-nodes`;
- `sacct` input has no stated period, or the periods do not cover the window or
  leave a hole in it;
- pod records of one round give one pod two different GPU requests. The
  smaller one is counted, and a finding says which;
- record times far from the rest were ignored when placing the window;
- jobs with GPUs have no account and no user;
- a GPU count is unknown: DRA claims that could not be resolved, `sacct` rows
  without a count or that contradict each other;
- rows of the `sacct` output could not be read.

One pod record stands for at most 10 minutes, so with an agent `--interval`
above that no pod node ever covers the window.

A tenant with an agreed share that has no job or pod in the window is named in
a note, so that a spelling mistake shows. So are tenants that hold GPUs and
have no agreed share. That note names up to 50 of them, the ones with the most
GPU-hours first, and counts the rest. A MIG instance or a time-slicing replica counts as one
GPU, so a share is in the units the pod requests. With `sacct` input alone,
pods are not counted at all. Shards and MPS shares that
`AllocTRES` does not count as `gres/gpu` are not counted. A node that sends
nothing at all and that no `sacct` row names cannot be missed.

To try all this without a cluster:

```
go run ./tools/synth -scenario share-gap -dir out/share
go run ./tools/synth -list
```

The scenarios `list-pool`, `list-process`, `list-renamed`, `share-over-under`
and `share-gap` write a `lists.yaml` next to the records. Pass
`--slurm-nodes 'slurm-node-[0-1]' --platform-tenants monitoring` with them, and
the `--sacct-span` that the first line of `lists.yaml` shows.

## Rules

The catalogue is `pkg/rules/catalogue.yaml`. Each rule names a built-in check
from `pkg/rules/checks*.go`. Every rule has a manifest that breaks it in
`test/fixtures/bad` and the test suite fails if a rule stops firing. GPW-022 is
Kubernetes only: it does not run on them with `--platform openshift`.

Rules GPW-001 to GPW-029 cover pod settings, GPU use, namespaces, RBAC, Pod
Security Admission and OpenShift SCCs. `bin/gpuwarden rules` lists them with
their severity and platform. A rule can name `platforms` in the catalogue
(kubernetes, openshift, or leave it out for both).

Rules GPW-030 to GPW-041 cover admission webhooks, GPU sharing and nodes. All
run on both platforms.

| Rule | Severity | What it reports |
| --- | --- | --- |
| GPW-030 | high | validating webhook that sees pod creation and fails open (`failurePolicy: Ignore`, or unset on v1beta1) |
| GPW-031 | medium | the same for a mutating webhook |
| GPW-032 | high | validating webhook on pods with an `objectSelector` or `matchConditions`: the pod's author sets the labels and annotations and opts out. The message quotes the condition names |
| GPW-033 | medium | validating webhook on pods whose `namespaceSelector` uses labels other than `kubernetes.io/metadata.name` |
| GPW-034 | critical | webhook (either kind) served by a Service in a tenant namespace, named in `clientConfig.service` or by a URL like `<svc>.<ns>.svc` (any suffix after `.svc`) |
| GPW-035 | high | device plugin config time-slices GPUs (`replicas` > 1) while two or more tenant namespaces use GPUs |
| GPW-036 | medium | the same for MPS sharing |
| GPW-037 | medium | shared GPUs are not renamed, so a request for `nvidia.com/gpu` may get a slice |
| GPW-038 | medium | GPU node (a positive allocatable GPU resource, see below) running pods of two or more tenant namespaces |
| GPW-039 | high | validating webhook on pods whose `namespaceSelector` does not match a tenant namespace (one finding per namespace, naming it) |
| GPW-040 | medium | webhook (either kind) whose `clientConfig.url` is an IP address: the scanner cannot tell who runs it. Loopback (127.0.0.0/8, `::1`, `localhost`) is not reported, since the API server's own host serves it |
| GPW-041 | low | mutating webhook on pods with an `objectSelector` or `matchConditions`: same as GPW-032, but skipping a mutation mostly affects the tenant's own pod (Istio injectors opt in by label). It matters when the mutation enforces security |
| GPW-043 | high | tenant namespace has NetworkPolicies but none is a default-deny ingress (empty `podSelector`, `Ingress` in `policyTypes`, no allow-all rule), or a policy has an ingress rule that allows every source (empty `from`, an empty `namespaceSelector`, or an `ipBlock` set that reaches almost all of IPv4/IPv6 (so `0.0.0.0/0` except the RFC1918 ranges still counts for ingress, since it is the internet), a whole RFC1918 supernet (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, the usual pod network), or at least half of the combined private space (those three plus 100.64.0.0/10, by address count), or a `namespaceSelector` on `kubernetes.io/metadata.name` with `Exists` or `NotIn`). The message names the policy |
| GPW-044 | medium | tenant namespace has NetworkPolicies but none is a default-deny egress, or a policy has an egress rule that reaches every destination on every port. Policies are additive, so the allow-all rule is reported per policy even when a default deny exists. A rule limited to ports (DNS) does not count as allow-all, and neither does internet-only egress (`0.0.0.0/0` except the RFC1918 ranges). The same broad peers as GPW-043 count, except that only private reach matters for egress (an RFC1918 supernet, half of the combined private space, `Exists`/`NotIn` on the namespace name label). IPv6 egress is stricter than IPv4: many dual-stack clusters give pods global unicast IPv6 addresses, so `::/0` except `fc00::/7` can still reach other tenants' pods. An IPv6 `ipBlock` set is broad for egress when it covers almost the whole family, or most of `fc00::/7`, `fe80::/10` or `::ffff:0:0/96` |
| GPW-045 | high | tenant namespace runs workloads that request a GPU resource (including renamed shared ones) while no ResourceQuota sets `requests.<that resource>`. A quota on `nvidia.com/gpu` does not cover `nvidia.com/gpu.shared`, and a CPU-only quota does not cover GPUs |

GPW-010 now means no policy at all. GPW-043 and GPW-044 judge namespaces that
have policies, and GPW-044 stays quiet when there are none (GPW-010 covers
that). Cilium policies (`CiliumNetworkPolicy`, `CiliumClusterwideNetworkPolicy`)
are read when the API exists, but their content is not evaluated. A namespace
that a Cilium policy covers entirely is not reported by GPW-010, and GPW-043 and
GPW-044 do not claim it lacks a default deny. A policy covers a namespace when
its `endpointSelector` is empty (a `CiliumNetworkPolicy` in the namespace, or a
cluster wide one), or when a cluster wide policy selects only that namespace
through `io.kubernetes.pod.namespace`. Any other selector is partial and does
not count. The policy is credited per direction: only for ingress if it has
`ingress` or `ingressDeny` rules, only for egress if it has `egress` or
`egressDeny` rules. `enableDefaultDeny` set to false for a direction removes
the credit for it, and so does an allow rule with `fromEntities` or
`toEntities` containing `all` or `cluster` (egress to `world` is internet-only egress and stays clean, like 0.0.0.0/0 except the private ranges; `fromEntities: [world]` still opens ingress). So does a rule whose `fromCIDR`/`fromCIDRSet`/`toCIDR`/`toCIDRSet` (with `except`) are broad by the same ipBlock test and direction rules as above, and an empty `fromEndpoints`/`toEndpoints` selector in a `CiliumClusterwideNetworkPolicy` (every endpoint in the cluster). In both kinds, an endpoint selector whose only conditions are on the namespace label with `Exists` or `NotIn` reaches other namespaces and removes the credit too. So does a rule with `toPorts` or `icmps` but no `from*`/`to*` peer field, since Cilium reads that as every peer (a fully empty rule, `- {}`, is the default deny idiom and allows nothing). For egress only, a broad peer (or no peer) limited by `toPorts` to a few ports, such as DNS to anywhere, is not counted as open, as in GPW-044 for NetworkPolicy; ingress has no ports exemption. A rule that uses a peer field GPUWarden does not understand (`fromRequires`, `fromGroups`, `fromNodes`, `toFQDNs`, `toServices`, `toGroups`, `toNodes`, `toRequires`, a `cidrGroupRef`) is not credited for that direction. A policy with no rules
guards nothing, and GPW-010 reports a namespace that only has such policies. The namespaces left unjudged are listed in the text output and in
`notes` in the JSON report (reason `cilium-not-evaluated`; the scan is not marked incomplete). An allow-all
ingress rule in a Kubernetes NetworkPolicy is still reported. A live scan
prints a `note:` line on stderr when it finds Cilium policies. If the Cilium
list is refused, GPW-010, GPW-043 and GPW-044 are skipped as not collected.
GPW-045 accepts `requests.<resource>` in a quota (Kubernetes only quotas
extended resources that way); confirm on lab cluster for distributions that
allow other forms.

Rule GPW-042 (binding to a tenant) belongs with the RBAC rules:

| Rule | Severity | What it reports |
| --- | --- | --- |
| GPW-042 | high, critical for `*` or cluster-admin, or for a RoleBinding in a platform namespace | ClusterRoleBinding that gives a tenant service account (the default one too), the `system:serviceaccounts:<tenant>` group or a broad group a ClusterRole that allows wildcards, secrets get/list/watch, pods create, pods/exec create, nodes/proxy, escalate, bind or impersonate, or writes on webhook configurations, the NVIDIA ClusterPolicy or DRA DeviceClasses. A role that was not collected is reported as unreadable. Subjects that GPW-021 already reports (cluster-admin, admin or edit to a broad group, cluster-admin to a tenant service account group) are left to GPW-021. A RoleBinding is reported when it binds a tenant service account (or its group or user form) from another namespace, or a broad group (system:authenticated, system:serviceaccounts, anonymous) in any namespace: high, critical when the binding is in kube-system, an OpenShift, operator or declared platform namespace. RoleBindings in the account's own namespace are not reported. "Full cluster access" (critical) needs a wildcard resource with a write or wildcard verb in `*`, the core group or a privilege-bearing group (rbac, admissionregistration, certificates, authentication, authorization, apiextensions, apiregistration, oauth.openshift.io, user.openshift.io, security.openshift.io), or an unscoped escalate, bind or impersonate on a wildcard resource; a wildcard resource in other named API groups is high when it can write and not reported when read-only, except for secrets, OAuth tokens and identities. A wildcard verb on any resource is always at least high ("all verbs on ..."). Also covered: writes on CustomResourceDefinitions and APIServices, and deletecollection wherever delete counts. Also covered: writes on NetworkPolicies, namespace update or patch, ResourceQuota and LimitRange changes, pods/ephemeralcontainers and admission policies |

GPW-009 reports three ways a pod can ask for GPUs past the scheduler. The
variable and the mounts are high, the annotation is medium.

- `NVIDIA_VISIBLE_DEVICES` set in a container that does not request an NVIDIA
  GPU (`amd.com/gpu` and `gpu.intel.com/*` requests do not excuse it). A
  container that is certain to get an NVIDIA GPU through a claim (see below)
  is left out. The value can be written
  in the spec, or come from a ConfigMap (`configMapKeyRef`, or `envFrom` with
  its `prefix`, applied in the order Kubernetes uses) or from an annotation,
  label, name or namespace of the pod. An optional reference to something that
  is missing is skipped, as the kubelet does, so the earlier value stands.
- A hostPath volume mounted below `/var/run/nvidia-container-devices`, with or
  without a GPU request. The toolkit reads a `/dev/null` mounted there as the
  name of a device (also the `cdi/` and `imex/` forms) when
  `accept-nvidia-visible-devices-as-volume-mounts` is on, which it is not by
  default, and takes it over the variable. The path is compared as written:
  `/run/nvidia-container-devices` is not read. A mount with a `subPath`, an
  `emptyDir` or a ConfigMap is not a `/dev/null` mount. Another host path is
  reported too, since it may be a link to `/dev/null`. The device plugin's
  `volume-mounts` strategy adds its own mounts at the runtime, not in the pod
  spec. A claim is followed to its PersistentVolume, and a `hostPath` volume
  there is judged the same way. This covers claims, claim templates of
  ephemeral volumes and of StatefulSets. When the claim or the volume is not in
  the input, or the claim is not bound, the pod is listed as not judged.
- A pod annotation that names a CDI device, with or without a GPU request. See
  below.

A pod annotation can name a CDI device to inject. It is only a request. Whether
it gives the pod a GPU depends on how the node is set up, which the scan can't
see, so the finding is medium and says "asks for":

| Annotation on the pod | Who acts on it |
| --- | --- |
| `cdi.k8s.io/<any>` | NVIDIA's container runtime in `cdi` mode, or in `auto` mode when every name has a kind, and only when the annotation reaches it. CRI-O copies pod annotations into the container it starts. containerd does so only with `pod_annotations` set on the runtime handler, which is not its default and which NVIDIA's toolkit does not set. |
| `nvidia.cdi.k8s.io/container.<name>`, `nvidia.cdi.k8s.io/pod`, `nvidia.cdi.k8s.io` | The NRI plugin of NVIDIA's container toolkit, which the GPU Operator runs with `cdi.nriPluginEnabled` (off by default). NVIDIA [documents](https://docs.nvidia.com/datacenter/cloud-native/gpu-operator/latest/cdi.html) that a pod in any namespace can ask it for a GPU that is not a management device. The most specific key wins. |

This was tried on one node: an A100, k3s v1.35.12 (containerd 2.2) and GPU
Operator v26.7.3, with the driver and the toolkit installed on the host, so the
NRI plugin did not run. No pod annotation gave a GPU there. A live scan of that
node reported the pod with the `cdi.k8s.io/` annotation; the NRI form was not
checked in that scan. The CRI-O and NRI
rows come from the source code and NVIDIA's documentation and have not been
tried.

containerd and CRI-O also inject CDI devices themselves, but from container
annotations, which a pod spec can't set. The device plugin's `cdi-annotations`
strategy writes its annotations there, so ordinary device plugin use is not
reported.

The scan can't see how the nodes are set up, so it reports the annotation
wherever it is. NVIDIA's runtime in `cdi` mode also takes `all`, an index or a
GPU or MIG UUID without a kind in a `cdi.k8s.io/` annotation, and reads it as
`nvidia.com/gpu`, so those are reported too. It counts these kinds as NVIDIA GPUs: `nvidia.com/gpu`,
`management.nvidia.com/gpu`, `runtime.nvidia.com/gpu`,
`k8s.device-plugin.nvidia.com/gpu`, `k8s.gpu.nvidia.com/device` and
`k8s.gpu.nvidia.com/claim`, and the `imex-channel` kinds as IMEX channels. Any
other name, or one that is not written as `vendor/class=device`, is listed as
not judged. So is an NRI annotation that names a `management.nvidia.com/gpu`
device, because the plugin gives those only to the namespaces it is set up with.
A toolkit or device plugin set to another annotation prefix is not covered.

The sources, at the versions read: the
[CDI annotations](https://github.com/cncf-tags/container-device-interface/blob/v1.0.1/pkg/cdi/annotations.go),
containerd ([CDI](https://github.com/k3s-io/containerd/blob/v2.2.10-k3s1/internal/cri/server/container_create_linux.go),
[pod annotations](https://github.com/k3s-io/containerd/blob/v2.2.10-k3s1/internal/cri/server/container_create.go)),
CRI-O ([CDI](https://github.com/cri-o/cri-o/blob/v1.34.0/internal/factory/container/device_linux.go),
[pod annotations](https://github.com/cri-o/cri-o/blob/v1.34.0/internal/factory/container/container.go)),
[NVIDIA's container runtime](https://github.com/NVIDIA/nvidia-container-toolkit/blob/v1.20.3/internal/config/image/cuda_image.go)
and its
[NRI plugin](https://github.com/NVIDIA/nvidia-container-toolkit/blob/v1.20.3/cmd/nvidia-ctk-installer/container/runtime/nri/plugin.go).

A scan never reads a Secret. A variable set by a `secretKeyRef`, a
`resourceFieldRef`, a field filled in at run time, or a ConfigMap that is not in
the input is listed under skipped rules as not judged. An `envFrom` source that
cannot be read is only listed when something else points at a GPU container:
the image name contains `cuda` or `nvidia/`, the pod uses an NVIDIA runtime
class, or its node offers an NVIDIA GPU. Variables built into an image are not
seen at all. Of a ConfigMap read for this, the report and the scan keep only
whether the referenced key asks for GPUs, not its value.

For GPW-009 and GPW-047 a DRA claim counts like a request when the container
is certain to get an NVIDIA GPU from it: the container names the claim, and a
request it gets from it is met by an NVIDIA class, with at least one device, in
every `firstAvailable` alternative. A claim entry with `request` gets only that
request, and one written as `request/subrequest` does not count. Only these
claims are recognized:

- The count is one or more (`ExactCount`, the default). A count of 0 or a value
  that cannot be read does not count.
- `allocationMode: All` counts only when the claim's `status.allocation` shows
  a device of the `gpu.nvidia.com` driver for that request, and only in a live
  scan. Kubernetes 1.32 can run such a pod with no device at all. In a file
  scan, anyone who writes the file can write the status, so `All` never counts
  there, also in a dump saved from a cluster. The finding says so.
- The class is `gpu.nvidia.com`, `mig.nvidia.com` or `vfio.gpu.nvidia.com`, or
  another collected DeviceClass that selects the `gpu.nvidia.com` driver. A
  collected class wins over its name. It counts when one of its selectors has
  `device.driver == 'gpu.nvidia.com'` as the whole expression or as one term of
  an `&&` chain, as NVIDIA's own classes do. A device has to match every
  selector, so the others only narrow the match. An `||` or `?:` outside
  brackets, a comment or a backslash makes an expression not count, as does any
  other way of writing the comparison.
- Claims, templates and classes are `resource.k8s.io` objects.

Drivers you add with `gpuDrivers` do not count here, since
`NVIDIA_VISIBLE_DEVICES` and the NVIDIA runtime hand out NVIDIA GPUs. A claim
or template that is not in the input does not count, and the finding stays. Of
two objects or two pod entries with one name, all have to count. In a live scan
the claim that was made for a running pod is read, not its template. A
template has no status, so a Deployment whose template asks for `All` stays
reported even when its pods hold GPUs.
NVIDIA's driver sets `NVIDIA_VISIBLE_DEVICES=void` for the devices it hands
out ([vfio](https://github.com/kubernetes-sigs/dra-driver-nvidia-gpu/blob/main/cmd/gpu-kubelet-plugin/vfio-cdi.go),
[CDI library](https://github.com/NVIDIA/nvidia-container-toolkit/blob/main/pkg/nvcdi/lib_test.go)).
This has not been tried on a real DRA driver.

For GPW-009 and GPW-047 a request silences the finding only when it can be
handed out. The quantity must be above zero, and the name has to be one of:

- `nvidia.com/gpu` or a MIG profile such as `nvidia.com/mig-1g.5gb`, either
  with `.shared`.
- A name published by a sharing config of a platform namespace: `kube-*`,
  `openshift-*` on OpenShift, the namespace a ClusterPolicy reports in its
  status, and those you name with `--platform-namespaces`. A ConfigMap a
  ClusterPolicy points at also counts in `gpu-operator` or
  `nvidia-gpu-operator` when no policy reports a namespace, as in a file. The
  name of a namespace alone is not enough, so name the namespace of a device
  plugin you installed yourself, whatever it is called.
- In a live scan, a name a node offers that is an NVIDIA GPU:
  `nvidia.com/gpu.*`, `nvidia.com/mig-*`, `vgpu`, `pgpu`, a GPU model such as
  `a100` or `GA102GL_A10`, or `GRID_*`. NIC names such as `nvidia.com/rdma_*`
  do not count.
- `deviceclass.resource.kubernetes.io/gpu.nvidia.com` (also `mig.nvidia.com`
  and `vfio.gpu.nvidia.com`), or a resource a GPU DeviceClass names in
  `extendedResourceName`.

Then `nodeName` decides how strict the check is. Without it the scheduler
places the pod only once a node offers the resource, so a GPU node pool that is
scaled to zero gives no finding. With it the scheduler is skipped, and the
kubelet drops a resource the node does not have and starts the pod anyway. So
the named node has to list the resource in `status.allocatable`. For a DRA
backed resource on a node that does not list it, a live pod needs a claim in
`status.extendedResourceClaimStatus`. A running pod always has `nodeName`, so
it is judged this way. When the named node was not read, a publishable name is
accepted and the pod is listed as not judged.

GPW-047 also reports, as low, the containers without a request in a pod where
another container has one, when they set `NVIDIA_VISIBLE_DEVICES` or run a CUDA
or NVIDIA image.

Rules GPW-046, GPW-047 and GPW-052 cover GPU access outside the device plugin and batch queues:

| Rule | Severity | What it reports |
| --- | --- | --- |
| GPW-046 | high | GPU operator ClusterPolicy with the container toolkit enabled and a volume-mounts or CDI device list strategy (toolkit or device plugin env `DEVICE_LIST_STRATEGY`, or `cdi.enabled`) that does not set toolkit env `ACCEPT_NVIDIA_VISIBLE_DEVICES_ENVVAR_WHEN_UNPRIVILEGED=false`: an unprivileged pod with `NVIDIA_VISIBLE_DEVICES=all` gets every GPU without requesting one |
| GPW-047 | high | workload with a `runtimeClassName` whose RuntimeClass handler starts with `nvidia` and no NVIDIA GPU resource request that can be handed out (see above); low for single containers without one that may still get GPUs |
| GPW-052 | high | Kueue or Volcano is installed (a ClusterQueue, LocalQueue or Volcano Queue exists) and a GPU workload in a tenant namespace has no `kueue.x-k8s.io/queue-name` label (Volcano: `schedulerName` is not `volcano`) while the namespace has no GPU ResourceQuota. A Kueue ClusterQueue with an empty `namespaceSelector` (`{}` matches every namespace) is reported at medium severity under the same rule |

Notes on GPW-046, GPW-047 and GPW-052:

- GPW-046 reads the ClusterPolicy only. Without one (drivers installed on the
  host) it reports nothing, because the toolkit config is on the node. An image
  that bakes in `NVIDIA_VISIBLE_DEVICES=all` (the `nvidia/cuda` images do) shows
  nothing in the pod spec and cannot be found statically: that case needs an
  active probe, a pod with no GPU request that runs `nvidia-smi -L`. With the
  default `envvar` strategy nothing is reported, since the plugin itself uses
  the variable and the setting cannot be turned off.
- Kueue and Volcano are optional APIs: a cluster without them is not a gap and
  is not warned about. Their presence is judged by the objects read, so an
  installed Kueue with no queue defined looks like none. A list that is refused
  makes GPW-052 run on what it has and the scan incomplete.
- A quota on a renamed GPU resource counts for GPW-052 when the rename comes
  from the platform: the config a ClusterPolicy points at, or a device plugin
  in a platform namespace. Name other plugin namespaces with
  `--platform-namespaces`. A tenant's config cannot make a quota count.
- The field names these rules rely on are written from vendor documentation
  and are kept in `pkg/rules/checks_gpuaccess.go`, marked "confirm on lab
  cluster".

Rules GPW-053, GPW-054, GPW-055 and GPW-057 cover platform components and MIG:

| Rule | Severity | What it reports |
| --- | --- | --- |
| GPW-053 | high, critical with a NodePort or LoadBalancer head Service; one step lower when it depends on something unreadable | RayCluster in a tenant namespace without token authentication: `RAY_AUTH_MODE=disabled` (spec or running pods), `authOptions.mode: disabled`, a Ray version older than 2.52, or nothing set on a version older than 2.61. With nothing set on 2.61 or later, or with an unknown version even when a token is asked for, the message says what cannot be told |
| GPW-054 | high | tenant identity that can write DRA claim allocations or device status, ResourceSlices or DeviceClasses, see below. What GPW-042 already reports is not repeated |
| GPW-055 | high | ClusterRoleBinding that lets a group holding every user create or change batch objects (Kubeflow, Ray, Kueue, JobSet, Volcano and the like). Roles GPW-021 or GPW-042 report are left to them |
| GPW-057 | high | tenant pod on a MIG node, or asking for a MIG device, that is privileged, mounts `/proc`, `/proc/driver` or a `/proc/<pid>` directory (or its `root` or `cwd`), or sets `NVIDIA_MIG_CONFIG_DEVICES` or `NVIDIA_MIG_MONITOR_DEVICES` to `all` with SYS_ADMIN |

Notes on these four:

- GPW-053 reads the Ray version from the tag of a `rayproject/ray` or
  `rayproject/ray-ml` image, then from `spec.rayVersion`. KubeRay 1.8 and later
  turn authentication off unless `spec.authOptions.mode` is `token` or the
  variable is set, whatever the Ray default is. Pods can add the finding but
  never clear it. RayClusters are optional: a cluster without the API is not a
  gap, a refused list skips the rule. Only RayCluster objects are read, and an
  Ingress in front of the head is not checked.
- GPW-054: Kubernetes 1.36 split the writes on ResourceClaim status, and the
  rule follows the API server version of a live scan:

  | Grant | Before 1.36 | 1.36 and later | Version not read (files) |
  | --- | --- | --- | --- |
  | `update` or `patch` on `resourceclaims/status` | reported: it writes allocations, reservations and device status | quiet, it is no longer enough | not judged, and the report says so |
  | `update` or `patch` on `resourceclaims/binding` in a ClusterRoleBinding, without `resourceNames` or with the empty name | nothing to grant | reported | reported |
  | `associated-node:` or `arbitrary-node:` verbs on `resourceclaims/driver` without `resourceNames`, or `arbitrary-node:` with them | nothing to grant | reported | reported |
  | plain `update` or `patch` on `resourceclaims/driver` without `resourceNames` | nothing to grant | grants nothing | reported |
  | `associated-node:` verbs with `resourceNames`, to a group | nothing to grant | reported | reported |

  The last row is the shape a DRA node driver uses, so one service account
  holding it is not reported. A group is never a driver. A tenant that gets
  exactly that shape for its own service account is therefore missed.
  From 1.36 the split hangs on the feature gate
  `DRAResourceClaimGranularStatusAuthorization`, which is on by default. When
  a `kube-apiserver` pod in `kube-system` starts with it off, by name or with
  `AllBeta=false`, `resourceclaims/status` writes are reported again. Without
  such a pod to read, as on a managed control plane or on OpenShift, a tenant
  that holds one is listed as not judged. A gate set in any other way than
  with `--feature-gates` is not seen.
  A RoleBinding, or `resourceNames` without the empty name, grants nothing on
  `resourceclaims/binding`, because the API server checks that permission for
  the whole cluster and with no name. The rule does not check that the same identity also holds
  `resourceclaims/status`. It was written from the Kubernetes 1.36.0 source and
  has not been tried on a 1.36 cluster.
  A DRA driver, or a scheduler that binds claims, installed outside the
  platform namespaces looks like a tenant. Declare it with
  `--platform-namespaces`.
- GPW-055: the Kueue batch user role as shipped also writes `batch/jobs`, so
  GPW-042 is the rule that reports it.
- GPW-057 leaves an added SYS_ADMIN to GPW-005 and the `/dev/nvidia-caps` and
  `/proc/driver/nvidia` mounts to GPW-008. A node counts as MIG from its
  `nvidia.com/mig.config` label (other than `all-disabled`), a `-MIG-` product
  label or allocatable `nvidia.com/mig-*`. If nodes cannot be read, only pods
  that request a MIG device are judged and the scan is incomplete.

Rules GPW-048 to GPW-051 cover node GPU state and DRA:

| Rule | Severity | What it reports |
| --- | --- | --- |
| GPW-048 | high | node whose GPU Feature Discovery labels say each GPU is shared (`nvidia.com/gpu.replicas` > 1, or `nvidia.com/gpu.sharing-strategy` time-slicing or mps) and that runs GPU pods of two or more tenant namespaces. Per node, from what the node reports |
| GPW-049 | medium | node whose `nvidia.com/mig.config.state` label is present and not `success` while tenant GPU pods run on it |
| GPW-050 | high | a GPU DeviceClass exists (DRA), a tenant namespace has GPU pods or claims, and no ResourceQuota in it caps DRA devices (`<class>.deviceclass.resource.k8s.io/devices` or `count/resourceclaims.resource.k8s.io`) |
| GPW-051 | critical | ResourceClaim or ResourceClaimTemplate in a tenant namespace with `adminAccess: true`, or a tenant namespace labelled `resource.kubernetes.io/admin-access=true` |

Rules GPW-058 to GPW-061 cover secondary networks, the ones Multus adds next
to the pod network. NetworkPolicy does not reach them.

| Rule | Severity | What it reports |
| --- | --- | --- |
| GPW-058 | high, low when the Multus ConfigMap turns `namespaceIsolation` on | tenant pod or workload template that names a NetworkAttachmentDefinition of another tenant namespace, in `k8s.v1.cni.cncf.io/networks` (both forms) or `v1.multus-cni.io/default-network` |
| GPW-059 | medium, high when the same VLAN or partition key is declared | networks that put two or more tenant namespaces on one segment: macvlan or ipvlan on the same master, vlan with the same master and VLAN id, the same SR-IOV resource and VLAN (or no VLAN), the same InfiniBand P_Key (or none, or 0x7fff), IPoIB on the same interface |
| GPW-060 | high for `trust: on`, medium for spoof checking off (any set value but `on`) | SR-IOV network that tenants can use |
| GPW-061 | medium | macvlan, ipvlan or SR-IOV network (SR-IOV only with IPAM) that pods of a tenant namespace attach with no MultiNetworkPolicy limiting their ingress. Once per network and namespace, with the number of pods |

Notes on these four:

- A tenant is a namespace. Two namespaces of one team count as two tenants.
  Declare platform namespaces with `--platform-namespaces`, including the
  namespace of a network operator that is not a system namespace.
- A network counts for a tenant when it is defined in the tenant's namespace,
  or when a tenant pod attaches it. Networks in `default` and in
  `globalNamespaces` are published for everyone: attaching one is not reported
  by GPW-058, and it counts for GPW-059 only through the pods that use it.
  Attaching a network in a platform namespace is not reported by GPW-058 either.
- The Multus setting is read from the `multus-daemon-config` ConfigMap in a
  platform namespace (`kube-system`, `openshift-multus` on OpenShift, or one
  declared with `--platform-namespaces`). An unqualified `default-network` is
  looked up in its `multusNamespace`, `kube-system` when unset. An
  install configured by flags or by a file on the node cannot be seen, and
  GPW-058 says so. It also says the setting is unknown when one of the
  ConfigMaps cannot be read.
- In a scan of files nothing in a file lowers or removes a finding. A pod or
  Job status ends nothing. A Multus ConfigMap that turns `namespaceIsolation`
  on does not lower GPW-058, its `globalNamespaces` publish nothing, its
  `systemNamespaces` exempt no pod from default networks, and an unqualified
  network is looked up in `kube-system` and in every `multusNamespace` named.
  A live scan takes the ConfigMaps at their word: isolation is on when all of
  them turn it on, and only the `globalNamespaces` they all share are
  published.
- `openshift-multus` is a platform namespace only on OpenShift. Without
  `--platform openshift`, a scan of files says it did not read its ConfigMap.
- GPW-059 reports what the Kubernetes objects say. Switch port VLANs, VXLAN on
  a DPU and P_Keys that the subnet manager assigns by GUID can separate tenants
  and are not visible. A declared P_Key is applied by ib-kubernetes, not by the
  CNI, and is not verified here. With `ibKubernetesEnabled`, the key is
  read from the `mellanox.infiniband.pkey` annotation. The same master name on two nodes is assumed
  to be the same network.
- What cannot be judged is not a finding. It is listed as `not-judged` in the
  report and leaves the exit code alone: `spec.config` that is missing (the
  file is on the node), an SR-IOV network without the `resourceName`
  annotation, a network name Multus would refuse, a referenced network that is
  not in the scanned objects, and the cases below.
- In files, a value of the wrong type or JSON that cannot be read is listed as
  `setting-unknown`, and the scan exits 3. With `--live` a broken CNI
  configuration stays `not-judged`, because any tenant could store one and keep
  every scan incomplete.
- The CNI types macvlan, ipvlan, vlan, sriov, ib-sriov and ipoib are judged.
  tuning, bandwidth, portmap, firewall, sbr, vrf, route-override, rdma and loopback
  put no pod on a wire and are ignored, as is `ovn-k8s-cni-overlay` without a
  `topology`, which is the cluster network. Every other type that tenants can
  use (ovs, cnv-bridge, bridge, host-device, bond, OVN-Kubernetes localnet and
  layer2, and so on) is listed as `not-judged`.
- Operator objects (SriovNetwork, SriovIBNetwork, MacvlanNetwork,
  IPoIBNetwork) are not read: the scan reads the NetworkAttachmentDefinition
  they create, so a directory that holds only the operator objects shows
  nothing for them.
- `defaultNetworks` in the Multus ConfigMap, together with `clusterNetwork`
  or `multusConfigFile: "auto"`, attaches networks to every pod outside `systemNamespaces`. Those with a
  NetworkAttachmentDefinition in `multusNamespace` are judged like any other
  attachment, and the rest are listed as `not-judged`.
- Two definitions of one network in the files are combined, so what either of
  them allows counts, and the finding says so. A network without a namespace is judged for its own
  settings, and tenants are not compared on it.
- Segments are matched by name only. Overlapping IPAM ranges are not matched,
  and neither is the same wire under different names, such as the interface
  `ens1f0.100` and VLAN 100 on `ens1f0`, ipvlan on `ib0` and an IPoIB network
  on `ib0`, or two SR-IOV resource names on one port.
- GPW-060 does not report an unset `spoofChk` or `trust`, because the default
  depends on the NIC driver.
- A policy counts for GPW-061 when it selects the pod and covers ingress, and no
  selected policy allows every source. Egress, what a narrower rule allows,
  whether anything enforces the policy, InfiniBand, vlan networks and SR-IOV
  networks without IPAM are not checked.

GPW-056 checks the versions of the GPU stack (see
[Known-vulnerable versions](#known-vulnerable-versions)):

| Rule | Severity | What it reports |
| --- | --- | --- |
| GPW-056 | high, critical when a matched flaw is rated critical | Container Toolkit, GPU Operator, GPU driver, vGPU Manager, KAI Scheduler, containerd, CRI-O, DCGM, DCGM Exporter, Ray, Kubeflow Pipelines, Kubeflow Model Registry, KubeVirt, NVSentinel, YuniKorn, Volcano, Argo Workflows, vLLM, SGLang, Triton or Dynamo at a version with a published isolation flaw. One finding per component and version; inference servers (Ray included), and schedulers and platform services outside system and `--platform-namespaces` namespaces, get one per namespace and never more than high in a tenant namespace |

Rules GPW-062 to GPW-066 and GPW-092 cover GPU sharing layers, network volumes and inference
servers. They judge tenant namespaces only, not platform ones:

| Rule | Severity | What it reports |
| --- | --- | --- |
| GPW-062 | high, medium in two cases | container that uses HAMi or Volcano vGPU and sets `CUDA_DISABLE_CONTROL` (HAMi: a value read as true; Volcano: any value), which leaves HAMi-core out. Also a container that writes `CUDA_DEVICE_MEMORY_LIMIT_<n>`, `CUDA_DEVICE_SM_LIMIT` or `CUDA_DEVICE_SM_LIMIT_<n>` itself, or mounts over `/etc/ld.so.preload` or, on HAMi, `/overrideEnv` (neither mount was tried on a node). Medium: the unindexed `CUDA_DEVICE_MEMORY_LIMIT`, `GPU_CORE_UTILIZATION_POLICY=disable` on a core share of 1 to 99, or `CUDA_DISABLE_CONTROL=true` on a plain `nvidia.com/gpu` request on a cluster where a node carries HAMi's registration |
| GPW-063 | high for NFS, medium for the other types | pod volume of type `nfs`, `cephfs`, `rbd`, `iscsi`, `glusterfs`, `fc`, `quobyte`, `scaleIO`, `storageos`, `azureFile`, `azureDisk`, `awsElasticBlockStore`, `gcePersistentDisk`, `cinder`, `vsphereVolume` or `portworxVolume`; an inline `csi` volume of `nfs.csi.k8s.io`, `smb.csi.k8s.io`, `file.csi.azure.com`, `blob.csi.azure.com` or `gcsfuse.csi.storage.gke.io`; a `flexVolume` of `fstab/cifs` or `microsoft.com/smb`. All with no claim in between |
| GPW-064 | medium | inference server that sets `VLLM_SERVER_DEV_MODE` to a number other than 0; `VLLM_ALLOW_RUNTIME_LORA_UPDATING` with `--enable-lora`; `DYN_ENABLE_FRONTEND_ADMIN_API` with a `DYN_FRONTEND_ADMIN_HOST` that is not loopback or comes from `status.podIP` or `status.hostIP`; or Triton `--model-control-mode=explicit` without restricting `model-repository` on each protocol that is on |
| GPW-065 | medium | two or more tenant namespaces ask the same product (HAMi, Volcano vGPU or KAI Scheduler) for part of a GPU |
| GPW-066 | medium, high for Ollama | vLLM, SGLang, Triton, Text Generation Inference, Ollama or the Dynamo frontend that asks callers for no key or certificate, on a port that no NetworkPolicy keeps other namespaces from |
| GPW-092 | low | vLLM or SGLang with prompt caching on that the NetworkPolicies let two or more tenants call, where GPW-066 has no finding ([shared prompt cache](#shared-prompt-cache-gpw-092)) |

Notes on these rules:

- Values from a ConfigMap, a Secret, a field reference or `envFrom` are not
  judged. The one exception is Volcano and `CUDA_DISABLE_CONTROL`, where the
  name alone decides.
- HAMi 2.11 and later also write the limits to `/overrideEnv`, which HAMi-core
  loads over the pod's variables, unless the pod sets
  `hami.io/limit-delivery: env` or the whole cluster is set to
  `limitDelivery: env`. The scan reads the annotation, not the cluster setting.
  An indexed core limit is not in that file, so it always stays.
- HAMi and Volcano resource names are the chart defaults. A cluster that renamed
  them is not judged. Pods in `mig` mode are left alone, since the hardware
  limits them. KAI HamiCore is not covered by GPW-062.
- GPW-063 cannot see export settings, Kerberos or an export that belongs to one
  tenant. Declare a storage provisioner's namespace with
  `--platform-namespaces`.
- An inline `csi` or `flexVolume` driver that is not in the list is not judged.
  The scan names it under "Settings not judged" (a `not-judged` note
  in the JSON report). Restricted Pod Security rejects `flexVolume` but allows
  inline CSI. To block that, use an admission policy on `spec.volumes[].csi`, or
  remove `Ephemeral` from the CSIDriver's `volumeLifecycleModes`.
  `csi.cert-manager.io` and `secrets-store.csi.k8s.io` are known to stay on the
  node and are not listed.
- GPW-064 says what a switch opens. It does not check who can reach the port
  (GPW-066 does, for servers without authentication).
  It reads the pod spec, not image defaults or config files. It looks for an
  interface left on by mistake. Someone who writes their own command can hide
  it, so no finding is no proof that it is off.
- In a command, GPW-064 finds `sh`, `bash`, `dash`, `ash`, `zsh` or `ksh` at
  any word, and reads the script only after short flags from `e l u x i` with
  `c` among them, with `-o pipefail` and `--` allowed, up to three quoted
  commands deep. A script file is not read. These are listed as not judged
  (`not-judged` in the JSON report): a shell followed by any other `-` or
  `+` word or by a redirection, a shell in a script with no script and no file
  (`curl ... | sh`, except after `command -v`, `which` and `type`), `su` or
  `runuser` with an option other than `-` or `-l`, `eval`, `env` with an option
  other than `-i` or `-u NAME`, a very long command and an open quote. Not
  read, and not listed: other interpreters (`python -c`, `fish -c`),
  `source <(...)`, `trap`, `flock -c`, `$(...)` inside double quotes and
  variables. An admin address from another reference is listed too
  (`not-judged`), as are `VLLM_ALLOW_RUNTIME_LORA_UPDATING` and the Dynamo
  admin settings when they may come from `envFrom` or a reference.
- GPW-062 does not read variables that come from `envFrom` or a reference. It
  lists such vGPU containers as not judged (`not-judged`), and never reads a
  Secret. `VLLM_SERVER_DEV_MODE` is read as vLLM reads it, with Python's
  `int()`, and a value it cannot read is listed too.
- Volcano Jobs (`batch.volcano.sh`) in saved files are not read by these
  rules; in a live cluster their pods are.
- GPW-065 does not check that the pods land on the same card. KAI's sharing mode
  is not read.

### Open inference servers (GPW-066)

A server is recognized by its command (`vllm serve`, `sglang serve`,
`tritonserver`, `text-generation-launcher`, `ollama serve` or `start`,
`python -m vllm.entrypoints.cli.main serve`, `python -m sglang.launch_server`,
`python -m dynamo.frontend`), or by the vLLM, TGI (also Google's TGI container)
or Ollama image when the pod names no command. A copy of an image under another
name, with arguments only and no command, is not recognized. Neither is a
server that such an image starts through a variable (`eval $CMD`), `su -c` or
`vllm-rs`. Each command of a script is judged on its own. For a known server image the answer is always a
finding, a not judged note, quiet because callers are limited, or quiet
because nothing serves (`sleep`, `vllm bench`, `ollama pull`, `--headless`,
a second SGLang node, an init container). What counts as limiting callers, as
each project documents it:

| Server | Listens on by default | Quiet when |
| --- | --- | --- |
| vLLM | every address, port 8000 | `--api-key`, `VLLM_API_KEY`, `--ssl-cert-reqs 2` with `--ssl-ca-certs`, `--uds`, loopback `--host` |
| SGLang | 127.0.0.1, port 30000 | `--api-key` or a loopback address. `--admin-api-key` alone is not enough |
| TGI | every address, port 3000 (80 in its image) | `--api-key`, `API_KEY`, loopback `--hostname` or `HOSTNAME` |
| Ollama | 127.0.0.1, port 11434 (every address in its image) | loopback `OLLAMA_HOST`. It has no key |
| Dynamo frontend | every address, port 8000 | `--tls-client-ca-cert-path`, `DYN_TLS_CLIENT_CA_CERT_PATH`, loopback host |
| Triton | every address, HTTP 8000 and gRPC 8001 | for each protocol: turned off, loopback, `inference` in the restricted APIs, or client certificates (gRPC only) |

- A quiet result does not mean the whole port is protected. vLLM's key covers
  only the `/v1`, `/v2`, `/inference` and `/cohere` paths, and TGI's leaves
  `/info` and `/metrics` open. The rule does not report that.
- vLLM's gRPC servers check no key: `--grpc` replaces HTTP with one, and
  `--grpc-port` adds one next to it.
- A key taken from a Secret or a ConfigMap, or printed by a command in the
  script, counts as set. The Secret is never read. An empty key is not set. A
  reference that is optional, or a variable the spec does not set, is not
  judged.
- NetworkPolicies are evaluated for the server's port: pod selectors, policy
  types, rules that add up, port ranges and named ports. A `from` that admits
  every namespace counts, also with a `podSelector` next to it, since any
  tenant can set that label. So does a `namespaceSelector` made only of
  `NotIn` and `DoesNotExist`. A selector that requires a namespace label counts
  as limiting, whatever the namespaces are. An address block counts as the
  other rules read it, and a wide private block that does not count that way
  is not judged.
- A pod with `hostNetwork` is reported whatever the policies say.
- Cilium, admin (`AdminNetworkPolicy` and similar) and Calico policies are not
  evaluated. One that clearly selects other namespaces or pods is ignored. One
  that might block the callers leaves the finding, marked unconfirmed in its
  message. One that might let callers past a NetworkPolicy is listed as not
  judged.
- Also listed as not judged: a key or address that may come from `envFrom` or a
  reference, `--config`, `--middleware`, a script or program that is not read,
  a variable that may add options, and a server on loopback next to a
  container other tenants can reach. A NetworkPolicy field of the wrong type
  leaves the scan incomplete (exit 3). When no other namespace can reach the
  pod on any port, none of these is listed.
- The work is limited per container (32 launches, 64 KiB of command text), per
  pod and per namespace. What goes over a limit is listed as not judged, and
  other namespaces are still judged. The time for reading commands still grows
  with the number of pods and the length of their scripts.
- In saved files the rule needs the `Namespace` object or a NetworkPolicy of
  the namespace. Without either, the input may just leave the policies out,
  and the server is listed as not judged.
- It does not see a service mesh that requires mutual TLS, a firewall in a CNI
  it does not read, Calico's cluster wide policies in a live scan, or custom
  resources that create these servers. It does not send a request to the
  server.

### Shared prompt cache (GPW-092)

vLLM and SGLang reuse the work of a prompt that starts the same as an earlier
one, whoever sent it. A caller can time responses and learn what others sent
([vLLM advisory](https://github.com/vllm-project/vllm/security/advisories/GHSA-4qjh-9fv9-r85r)).
Where GPW-066 reports such a server, its message says so, there is no second
finding, and GPW-092 is noted as "reported with GPW-066" instead of passing.
GPW-092 covers the rest: servers behind an API key or a NetworkPolicy, and
servers in platform namespaces, which GPW-066 does not judge.

It reports when caching is on and the NetworkPolicies that let callers reach
the server's port name two or more tenants by namespace name or label. A
server in a tenant namespace counts its own tenant, so one other is enough.
There is one finding for each server. Two servers in one container are judged
apart, each with its own port, cache setting and callers. It names up to 10 of the namespaces and
counts the rest. A finding you have accepted comes back when the tenants
change.

A namespace you have not declared counts as a tenant, so declare the namespace
of a gateway or of monitoring with `--platform-namespaces`. vLLM serves
`/metrics` on the API port, so a policy that lets Prometheus in names its
namespace.

- A policy that lets every namespace in, or no policy at all, names nobody.
  That is a "does not cover" note, not a finding.
- A policy that selects namespaces by label can only be matched against the
  Namespace objects in the input. In a file scan, and with `--namespace`, the
  rule says so instead of passing.
- Caching counts as on when the command says so
  (`--enable-prefix-caching`), or when the image is the project's own and its
  tag shows a release that has it on by default: vLLM 0.8.0 or later (0.7, and
  0.6.6 and up, with `VLLM_USE_V1=1`) and SGLang 0.4 or later. With `latest`,
  another image, a `--config` file, or an option that may select vLLM's old
  engine (0.8 to 0.10), a pooling task, or in SGLang `--enable-mis`,
  deterministic inference or the `dual_chunk_flash_attn` backend, the answer is
  a "may be on" note. `--no-enable-prefix-caching` and `--disable-radix-cache`
  turn it off, and so does SGLang's `--disaggregation-mode decode` without
  `--disaggregation-decode-enable-radix-cache`.
- A vLLM or SGLang image whose command is not read, such as a start script, is
  noted as not covered.
- Which key a caller uses can't be seen, and neither can a `cache_salt` that
  a client sends or a gateway adds. The finding stays with one. vLLM says
  [the salt is not an isolation boundary](https://docs.vllm.ai/en/stable/usage/security/).
- A server behind another container of its pod, such as a proxy, gets a "may
  be on" note, since what the proxy adds is not read.

Not seen: caching that a model turns off by itself, or a model that makes vLLM
use its old engine, caches that servers share with each other (SGLang HiCache
storage, KV connectors), Services or gateways in front of the pod, and callers
that only a Cilium or another policy admits. The rule reads settings and was
not tried against a running server.

### GPU metrics exporters (GPW-067)

dcgm-exporter, AMD's device-metrics-exporter and Intel XPU Manager label their
GPU metrics with the namespace, pod and container that use each GPU. A tenant
pod that reaches the port can read the names of other tenants' workloads and
how busy they are. No data of theirs leaks this way, so the rule is medium.
The finding covers the whole cluster, whichever namespace the exporter is in,
and platform namespaces are judged too.

A default NVIDIA GPU Operator install gets this finding: it runs dcgm-exporter
on port 9400 with the Kubernetes mapping on, sets no web config and creates no
NetworkPolicy. The fix is a NetworkPolicy in the operator's namespace. Put the
name of your own monitoring namespace in it, or Prometheus loses the metrics:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: dcgm-exporter-scrape, namespace: gpu-operator}
spec:
  podSelector: {matchLabels: {app: nvidia-dcgm-exporter}}
  policyTypes: [Ingress]
  ingress:
    - from:
        - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: monitoring}}
      ports: [{protocol: TCP, port: 9400}]
```

The policy has to be an ingress policy on the exporter's pods. An egress policy
in a tenant namespace does not protect the exporter, and the rule does not
count it. A tenant that writes its own policies, or has none, can send anyway,
and a policy that is there can start late on a new pod. On k3s with its built-in network policy controller, we saw
new pods under a default-deny egress policy read the metrics for up to about 2
seconds before they were blocked, and a tenant can repeat that with new pods.
With an ingress policy on the exporter, they were blocked from the first try.
Other network plugins were not tested. Kubernetes says that a plugin needs time
to handle a new policy and that nothing in the API tells when it is done, see
[Pod lifecycle](https://kubernetes.io/docs/concepts/services-networking/network-policies/#pod-lifecycle).
`gpuwarden verify b6` looks both right after its pod starts and 30 seconds later,
see [docs/VERIFY.md](VERIFY.md).

| Exporter | Recognized by | Listens on by default | Quiet when |
| --- | --- | --- | --- |
| dcgm-exporter | image whose name ends in `dcgm-exporter`, a variable that dcgm-exporter reads, such as `DCGM_EXPORTER_LISTEN`, or the command | every address, port 9400 | loopback `--address` or `DCGM_EXPORTER_LISTEN`, Kubernetes mapping off, no pod-resources mount |
| AMD device-metrics-exporter | image whose name ends in `device-metrics-exporter` | every address, port 5000 | loopback `--bind`, `-enable-k8s-scl=false`, no pod-resources mount |
| Intel XPU Manager 1.x | image whose name ends in `xpumanager`, or `xpum_rest_main` | where gunicorn's `--bind` says | `XPUM_EXPORTER_POD` not 1 (no pod names), no `XPUM_EXPORTER_NO_AUTH=1` (it then asks for a password), loopback |

All three are also quiet when a NetworkPolicy lets no other namespace reach
the port, or when nothing serves. Another container of the pod that serves on a
port other namespaces reach may pass the metrics on, so then the exporter is
listed as not judged instead. Limits:

- Authentication is a second layer, not the first. The GPU Operator has no
  field to mount a web config file into dcgm-exporter.

- A web config file of dcgm-exporter (`--web-config-file`,
  `DCGM_EXPORTER_WEB_CONFIG_FILE` or `web_config_file` in its config file) may
  hold only TLS settings, which keep nobody out. The file is usually a Secret,
  which is not read. With a web config and no NetworkPolicy the exporter is
  listed as not judged, not as safe.
- The config file is read when it comes from a ConfigMap. Only version 2 of its
  format is read.
- With `hostNetwork` the finding stands whatever the policies say. A
  `hostPort`, or a Service of type `NodePort`, `LoadBalancer` or with
  `externalIPs`, is named in the finding. When NetworkPolicy closes the pod
  but one of these opens the port, the exporter is listed as not judged:
  whether NetworkPolicy limits that traffic depends on the network plugin.
- A kube-rbac-proxy beside the exporter counts as authentication, unless it
  sets `--ignore-paths`.
- In a `--namespace` scan, exporters in other namespaces are listed as not
  judged, because their NetworkPolicies and Services were not read. In saved
  files the rule needs the `Namespace` object or a NetworkPolicy of the
  namespace, as GPW-066 does.
- Only workloads are judged. A ClusterPolicy, DeviceConfig or Helm values file
  that was not rendered is not. The xpumd of XPU Manager 2.x is not judged: its
  metrics name no pods. NetworkPolicies of Cilium, Calico and admin kinds are
  treated as for GPW-066.
- The rule sends no request. `gpuwarden verify` does, see
  [docs/VERIFY.md](VERIFY.md).

Things worth knowing about these rules:

- Findings are judged on structure and on what the platform runs, never on
  labels, annotations, tolerations or node selectors that tenants write. A
  selector is flagged for what it allows, not for what the current namespace
  labels say.
- The sharing config is read through a GPU operator ClusterPolicy
  (`devicePlugin.config.name`, ConfigMap in the operator namespace) or a
  standalone `nvidia-device-plugin*` DaemonSet that mounts a ConfigMap. A
  ConfigMap a tenant creates in its own namespace is ignored. A standalone
  plugin in `kube-system` (or another platform namespace) is read without
  `--include-system`; the finding is reported on the DaemonSet and names the
  tenant namespaces. A `rename` equal to the resource name is not a rename. A
  config that does not parse but mentions `sharing`, `timeSlicing` or `mps` is
  reported as "sharing config could not be parsed; assumed shared". A repeated
  YAML key is read the way the plugin reads it: the last one wins. MIG is not
  a finding on its own, and MIG together with time-slicing is only reported
  through GPW-035.
- Every live kind is read separately: webhooks (each kind), nodes, ConfigMaps
  and ClusterPolicy. If one cannot be read, only the rules that need it are
  skipped and the scan exits 3. A cluster without the NVIDIA operator CRD is
  fine, nothing is said.
- GPW-034 treats every namespace that is not a platform namespace as a tenant
  one. A policy engine or cert-manager running in its own namespace is flagged,
  and the fix is to make sure tenants cannot write there (there is no
  allowlist yet, apart from `--platform-namespaces`). On stock OKD, platform webhooks that fail open (GPW-031) can show up.
- GPW-005 reports SYS_ADMIN and ALL at high severity, and SYS_PTRACE, SYS_MODULE,
  SYS_RAWIO, NET_ADMIN, DAC_READ_SEARCH, BPF and PERFMON at medium. A `CAP_`
  prefix and lower case are accepted.
- GPW-008 also reports InfiniBand devices (`/dev/infiniband`, high) and IPMI
  devices (`/dev/ipmi*`, critical); IMEX channels are critical like the GPUs.
  RDMA through a device plugin resource mounts nothing and is not reported.
- GPW-008 also reports the kubelet `device-plugins` and `pod-resources`
  directories, `/run/nvidia`, `/var/run/nvidia-container-devices` and
  `/proc/driver/nvidia`, and paths under them. Host paths are cleaned first, so
  `/dev//shm` and `/dev/./nvidia0` are caught.
- In a live scan `kube-flannel` is a platform namespace only when it holds a
  flannel DaemonSet. Otherwise, and in a `--dir` scan, it is an ordinary
  namespace.
- GPW-030 to GPW-034, GPW-040 and GPW-041 report one finding per webhook configuration
  (and, for GPW-034, per service namespace) and list the webhook names, so a
  policy engine with a dozen webhooks is one line.
- The rules that compare or judge tenants treat every namespace that is not a
  platform namespace as a tenant. On a real cluster, pass the
  namespaces of your policy engine, cert-manager and the like with
  `--platform-namespaces kyverno,cert-manager` (comma list, repeatable). The
  list is your own input, tenants cannot change it. Those namespaces are
  scanned like any other one, and unlike system namespaces they are not
  skipped. What changes for them:
  - They are not judged as tenants by GPW-034 to 039, 042, 048 to 054, 056
    to 066, 068, 072, 078, 079, 081, 082, 091 and 092: they are not counted among the tenants that use GPUs or share a
    network, their workloads and service accounts do not get the tenant
    findings, and a flawed component in them is ranked as part of the platform.
  - GPU sharing configs and the Multus config in them are read as the
    platform's, which can change GPW-009, 035 to 038, 045, 047, 052 and 058 to 061.
  - GPW-042 rates a RoleBinding inside one as critical, since it gives a tenant
    power in a platform namespace.

  The list is printed on stderr and recorded in the JSON report
  (`scope.platformNamespaces`) and the HTML header. Without the flag nothing is
  exempted.
- A namespace that holds a Slurm cluster is declared with `--slurm-namespaces`
  instead, see [Slurm on Kubernetes](#slurm-on-kubernetes).
- A GPU is `nvidia.com/gpu`, `nvidia.com/gpu.*`, `nvidia.com/mig-*`,
  `amd.com/gpu`, `gpu.intel.com/*`, any `rename` value of a sharing config in
  force, and `<name>.shared`. GPW-009 and GPW-047 are stricter, see above. A node is a
  GPU node when one of them is allocatable with a positive quantity, and a pod
  asks for a GPU when it requests or limits one.
- GPW-035 to GPW-038 and GPW-081 see pods across namespaces. With `--namespace` a live scan
  also reads pods and DaemonSets from every namespace (nodes, ConfigMaps and
  ClusterPolicy were cluster wide already), evaluates on all of it, and keeps
  the findings that name the requested namespace. The extra objects are not
  counted in `summary.resources`. If that cluster-wide read is refused, the
  rules are listed as not collected and the scan exits 3.
- GPW-048 is the per node counterpart of GPW-035 and GPW-036. Those read the
  device plugin config and report on the ClusterPolicy once per tenant; GPW-048
  reads the labels GPU Feature Discovery puts on each node and reports on the
  node, only when pods of two or more tenants run there. A node can show up in
  GPW-038 (several tenants on the node), GPW-048 (the GPU itself is shared) and
  GPW-035 (the config says so); they answer different questions and are not
  merged. The label names are constants in `pkg/model/gpu.go`.
- Which key of the device plugin ConfigMap is in force is decided by the
  ClusterPolicy `devicePlugin.config.default` and by the node label
  `nvidia.com/device-plugin.config` (or `DEFAULT_CONFIG` of a standalone
  plugin). Keys nobody selects are ignored. When neither picks an existing key
  in a ConfigMap with several keys, every key is assumed in force and the
  message says so. The default is kept even when every GPU node has a label,
  which can report a sharing config that no node uses.
- The GPU operator namespace can have any name. It is a platform namespace
  when a collected ClusterPolicy reports it in `status.namespace`, when you
  declare it with `--platform-namespaces` (or in the config or profile), or,
  as before, when it is `gpu-operator` or `nvidia-gpu-operator` and holds the
  operator. An ownerReference to a ClusterPolicy is not proof: tenants write
  the ownerReferences of their own objects, so a forged one would hide the
  namespace from the scan.
- DRA: a pod whose `spec.resourceClaims` resolve, through the claim or the
  template, to a DeviceClass that names a GPU driver (`gpu.nvidia.com`, list in
  `model.GPUDRADrivers`) counts as a GPU user for GPW-035 to GPW-038, GPW-009
  and GPW-048 to GPW-050. Where a claim excuses a finding, GPW-009 and
  GPW-047 ask for more, see above: a GPU claim on the pod exempts only the
  containers that are certain to get a GPU from it. DeviceClasses, ResourceSlices, ResourceClaims and
  templates are optional APIs: a cluster without `resource.k8s.io` is fine. A
  ResourceSlice that publishes a GPU driver on a node makes it a GPU node. A
  claim that names a class that was not collected counts only if the class name
  contains the driver name. The telemetry agent reads claims and
  device classes through `resource.k8s.io` when a pod on its node has claims.
  Without them it credits no claim as a GPU and reports GPU use by such a pod
  as ANM-007 instead of ANM-001.
- ConfigMap bodies are read from every namespace, because the operator
  namespace is not known before the read. Only GPU configs are kept, in live
  and `--dir` scans alike: a body that mentions `sharing`, `mig-configs`,
  `mig-parted` or `migStrategy`. The rest is dropped as soon as it is decoded
  and is never written to a file or to the report. A login that may not read
  ConfigMaps cluster wide only loses the sharing rules.
- GPW-039 evaluates the `namespaceSelector` against the labels of each tenant
  namespace that was collected (`kubernetes.io/metadata.name` is always taken
  from the name). It is for validating webhooks only: a mutating webhook that
  adds convenience, like a sidecar injector, is allowed to skip namespaces.
  A selector on labels a tenant can edit is still reported by GPW-033 whatever
  the labels say now.
- GPW-034 and GPW-040 read `clientConfig.url` too: `<svc>.<ns>.svc[.suffix]`
  counts as that Service, an IP address (also a bare integer like
  `https://167772161`) is GPW-040 unless it is loopback (127.0.0.0/8, `::1`, `localhost`), and any other host is not reported, because
  the scanner cannot know where it runs.

Pod Security Admission on OpenShift: the missing-label rule (GPW-022) is
marked kubernetes only. OpenShift admits pods through SCCs and its label
syncer manages the PSA labels on tenant namespaces, so a missing label is
normal there. The platform is never guessed from labels or annotations,
because tenants can set those. `scan --live` takes it from the cluster
(whether the `security.openshift.io` API is served). If the cluster doesn't
answer clearly, the platform is `unknown` and the scan is incomplete.
`scan --dir` does not know the platform, even when the manifests hold SCCs, so
every rule runs. `--platform` sets it for both (`--openshift` is an alias for
`--platform openshift`). The same value decides
whether `openshift-*` namespaces count as system namespaces. Skipped rules,
with the reason (`platform` or `not-collected`), are listed in the text output
and in the JSON report. The
rules about a label that is set to privileged or baseline (GPW-023, GPW-024)
run on both platforms, because that is a deliberate choice.

Some rules look past the single object. GPW-017 follows the pod, then its
ServiceAccount, then the default (token mounted). In a live scan of OpenShift, GPW-012 drops
the finding on a workload template when no SCC its ServiceAccount may use
admits an arbitrary UID (read from SCCs and RBAC, never from live pods);
otherwise it stays. Findings on cluster scoped bindings
and SCCs carry the tenant namespace that holds the grant, in the report's
per-finding `namespace`.

The JSON report has a versioned schema, see
[docs/report-schema.md](report-schema.md). `verify --json` has its own,
see [docs/verify-schema.md](verify-schema.md).

`gpuwarden verify` exit codes: 0 all probes pass, 1 a leak in isolated mode,
2 usage or cluster error, 4 inconclusive. On a cluster with no dcgm-exporter
pod to find, B6 is inconclusive, so a run of all probes ends with 4. Name the
probes you want to leave it out. B8 is inconclusive, not a leak, when the
metadata service answers but gives nothing to read, such as `401` from EC2
IMDSv2.

### Shared storage (GPW-068 to GPW-072)

These rules read Kubernetes objects only. They see which directory a volume
names, not what the storage system lets a client do: export rules, client
lists, squash settings and symlinks are not visible. Tenants that share one
file system, each in a directory of its own, are not reported.

| Rule | Severity | What it reports |
| --- | --- | --- |
| GPW-068 | high, medium when every volume involved is read only | a PersistentVolume of one tenant on a directory that another tenant's volume names too, itself or a parent of it, on the same storage system. The finding is on the volume that is reached, one for each tenant that holds it |
| GPW-069 | medium, low on OpenShift unless the driver is opened to more namespaces | CSIDriver of a shared file system (NFS, SMB, Azure Files and Blob, GCS FUSE, WEKA, VAST, EXAScaler, FSx and Azure Lustre, Storage Scale, BeeGFS, CephFS) that allows `Ephemeral` volumes. An unknown driver that allows them is listed as not judged |
| GPW-070 | high, medium for fallback only | WEKA CSI plugin started with `--usenfs` or `--allownfsfailback` |
| GPW-071 | medium | Storage Scale CSI driver with `secureSslMode` not true |
| GPW-072 | critical, high where GPW-008 is already critical | tenant pod with a host path, or a tenant's `hostPath` or `local` PersistentVolume, that is, is under or contains `/var/lib/kubelet/pods` or `/var/lib/kubelet/plugins/kubernetes.io`, directly or through `/proc/<pid>/root` or `cwd` |

A volume is read only when its source says `readOnly`, or when it is
`ReadOnlyMany` only and its `mountOptions` have `ro`. A driver can ignore
mount options.

GPW-071 reads the `spectrum-scale-config` ConfigMap only where the driver can
be: the namespaces `ibm-spectrum-scale-csi` and
`ibm-spectrum-scale-csi-driver`, the namespace of a CSIScaleOperator object,
system namespaces and those named with `--platform-namespaces`. Elsewhere it
is listed as not judged. CSIScaleOperator objects are read from files only.
Settings that name no clusters are not judged, and neither is a driver whose
CSIDriver object is there without any settings.

GPW-072 is high, not critical, for `/`, `/var`, `/var/lib` and
`/var/lib/kubelet`, which GPW-008 already reports as critical. The sockets of
the drivers under `plugins` and `plugins_registry` are not reported.

The tenant of a volume is the namespace in its `claimRef`, or without one the
namespace of a PersistentVolumeClaim that names it in `spec.volumeName`. A
volume nobody claims is not judged. In a live scan neither is a `Released` or
`Failed` one. Where the directory is read from:

| Volume | Storage system is told apart by | Directory |
| --- | --- | --- |
| `nfs`, `nfs.csi.k8s.io` | server name or address | `path`, or `share` and `subDir` |
| `cephfs` | any shared monitor address | `path` |
| `hostPath`, `local` | node, from the `kubernetes.io/hostname` node affinity | `path`. A `hostPath` with no affinity can be on any node |
| `cephfs.csi.ceph.com`, also under a Rook prefix | `clusterID` and `fsName` | `rootPath` of a static volume, else `subvolumePath` |
| `csi.weka.io` | file system name only, since the cluster is named in a Secret. Two clusters with one file system name look the same | the path in the volume handle |
| `csi.vastdata.com` | VIP pool name or FQDN, and the cluster name in the handle | `export_path` with schema 2; else the handle when it starts with `/`; else `export_path` for a bucket; else `root_export` with `snapshot_base_path`, or with the handle |
| `fsx.csi.aws.com` | `dnsname` | `mountname` |
| `spectrumscale.csi.ibm.com` | file system UID in the handle | the path in the handle |
| `beegfs.csi.netapp.com` | management host in the handle | the path in the handle |

- Two names for one server, or a name and its address, are never taken to be
  one server. An IPv4 address written as IPv6
  (`::ffff:10.0.0.1`) is the same address.
- Two tenants whose directories overlap under two server names, monitor
  lists with nothing in common, `clusterID`s, VIP pools or VAST cluster names,
  or under a `cephfs` volume and a `cephfs.csi.ceph.com` one, get no finding.
  The volumes are listed as not judged.
- A provisioner that keeps a PersistentVolume on the parent directory of all
  its volumes, such as nfs-subdir-external-provisioner, is reported against
  each of them. Name its namespace with `--platform-namespaces`.
- A message names a few of the volumes that reach the directory, then how
  many other namespaces there are.
- Every other CSI driver and volume type is not judged, and the scan says so
  under "Settings not judged". That includes `exa.csi.ddn.com`, whose node
  plugin source is not published, and `azurelustre.csi.azure.com`.
- A driver installed under another name than its default is not recognized.
  Rook's CephFS prefix is the exception.
- The messages name volumes and namespaces, never a handle or an attribute.
- A CSI node plugin mounts the kubelet directories. Declare its namespace with
  `--platform-namespaces`, or GPW-072 reports it. A kubelet with another root
  directory (k0s and MicroK8s use their own) is not recognized.
- No finding is made for mount options. Root squash and `no_root_squash` are
  settings of the server.
- None of this was run against a storage system. The formats were read from
  the driver sources: csi-driver-nfs v4.13.6, csi-wekafs v2.9.7, vast-csi
  2.7.5, ceph-csi v3.18.2, aws-fsx-csi-driver v1.12.0,
  ibm-spectrum-scale-csi v3.2.0 and beegfs-csi-driver v1.8.0.

### KubeVirt passthrough GPUs (GPW-082)

| Rule | Severity | What it reports |
| --- | --- | --- |
| GPW-082 | high | NVIDIA GPU resource of `permittedHostDevices` in the KubeVirt object that pods of a tenant namespace can ask for. One finding per resource, with the number of namespaces |

A device plugin does not know who asks. A pod that names the resource gets the
VFIO device, with no virtual machine around it. A resource is reported when:

- its entry has `externalResourceProvider: true`, so another device plugin
  serves it, such as the one of the GPU Operator, or
- the KubeVirt object reports version 1.10 or older. Those releases have no
  admission check on host devices at all, with or without the field.

A newer KubeVirt, or an unread version, may deny pods the entries it serves
itself. Those are listed as not judged. That check is a
ValidatingAdmissionPolicy that was only on KubeVirt's main branch when this was
written, and it leaves `externalResourceProvider` entries out.

A namespace is not counted when a ResourceQuota without scopes sets
`requests.<resource>` to `"0"`. That also stops its virtual machines from using
the GPU. When no tenant namespace is left the rule is quiet. Files often lack
Namespace objects, so there the resource is still reported, for no namespace in
particular, when none is declared or an object sits in one that is not. A live scan leaves out the namespaces of the `kubevirt-controller` and
`cdi-sa` service accounts, when the ClusterRoleBinding of that name points at
them.

Your own admission policies are not read, so a resource that one of them denies
is still reported. Accept the finding there. A vendor build of an older
KubeVirt that carries the check is still reported. The rule does not look at
whether a node offers the resource now, and it reads the KubeVirt object only,
not the HyperConverged object of OpenShift Virtualization. NVIDIA devices that
are not GPUs are left out by their names (NVSwitch, audio, USB) or their vendor
id (network cards), and so are USB host devices.

It was written from the KubeVirt 1.9.1 and 1.10.0 source and tried on made-up
objects only, not on a cluster with passthrough GPUs.

### Private images reused across tenants (GPW-091)

| Rule | Severity | What it reports |
| --- | --- | --- |
| GPW-091 | medium | Pods of a tenant use `imagePullSecrets`, and on some node the kubelet starts an image that is already there without checking who asks. One finding per tenant namespace |

An image stays on a node after the pod that pulled it. A kubelet that does not
check credentials again starts it for another tenant's pod that names it with
`imagePullPolicy` `IfNotPresent` or `Never`. That pod needs no secret.

Setting `imagePullPolicy: Always` on your own pods does not protect the image,
though many people think it does. The policy that counts is the one of the pod
that wants to reuse the image, and whoever writes that pod chooses it.

Either of these closes it:

- the `AlwaysPullImages` admission plugin, which sets `Always` on every pod
- a kubelet 1.35 or newer with `imagePullCredentialsVerificationPolicy:
  AlwaysVerify`. On 1.33 and 1.34 the feature gate
  `KubeletEnsureSecretPulledImages` has to be on as well

The default policy is not enough on its own. It checks images pulled since the
check was turned on. Images that were on the node before, by an upgrade to 1.35
or by turning the gate on, have no pull record and stay open to everyone until
they are removed. The scan can't see which those are, so such a node is listed
as not covered and the rule does not pass for it.

We tried this on kind. On 1.34.0 the other tenant's pod started the image, also
after the owner had run it with `Always`, and `AlwaysPullImages` stopped it. On
1.35.0 the default stopped it and `NeverVerify` opened it again. A pod of the
other tenant with `Always` was refused in every case.

The scan reads the kubelet release from the Node objects, and whether
`AlwaysPullImages` is on from the `kube-apiserver` pods. A managed control
plane has no such pods, so the finding then says that the plugin could not be
seen. To read the kubelet settings, save them in a folder, one file for each
node, named after the node:

```bash
mkdir kubelets
for n in $(kubectl get nodes -o name); do
  kubectl get --raw "/api/v1/nodes/${n#node/}/proxy/configz" > "kubelets/${n#node/}.json"
done
gpuwarden scan --live --kubelet-config kubelets
```

This needs the right to `get` `nodes/proxy`, which is a strong one since it
reaches the kubelet API. An administrator can run the loop once. The scanner
and the agent need no new right. A node's `config.yaml` also works, as
`<node>.yaml`, but it does not show settings given as kubelet flags or in files
of `--config-dir`. It can show that a node is open. A node that looks closed
there is listed as not covered.

Only the verification policy and the feature gates are read, and nothing else
of a file is printed. A node without a file is judged by its release. Older
than 1.35 counts as not checking. 1.35 or newer is listed as not covered, so
the rule does not pass for it without its file. A file that can't be read, or
that names an unknown policy, leaves its node unjudged and the scan incomplete.

Not seen: images that were put on a node in another way, credentials that the
node itself has for a registry, an admission policy that sets `Always` in place
of the plugin, and the images of `preloadedImagesVerificationAllowlist`. Taints
and node selectors are not counted, since a tenant writes its own tolerations.
A pod with a pull secret may also use public images, which the scan can't tell
apart. On OpenShift every service account gets a pull secret for the internal
registry, so a pod that has no other secret counts only for images of that
registry. That is known by the name, `<account>-dockercfg-` and five
characters. A tenant that gives its own secret such a name is not reported. Image volumes count like container images. With the plugin on in
every API server pod that was read, but fewer such pods than control-plane
nodes, the scan says that it does not know. The rule was not run on a managed
platform or on OpenShift.

## Confidential computing checks

These rules compare what a cluster says about confidential computing with what
its settings show. They read configuration and node labels. They do not check
attestation, so none of their results proves anything about the hardware or
about what is protected. Every finding and note ends with its evidence level,
and the JSON report has it in `evidence`.

| Level | What it means | In this version |
| --- | --- | --- |
| configured | a setting somebody wrote, which may not be what runs | yes |
| reported by the node (`node-reported`) | a component on the node wrote it, so a compromised node can write anything | yes |
| proven by attestation | evidence that the hardware signed was checked against its maker's root | not by these rules. See [Attestation evidence](#attestation-evidence) |

A passing rule means the settings it reads do not contradict the claim. It does
not mean the workload is confidential.

### Claiming confidential computing

GPW-300 to GPW-309 and GPW-323 run only when the input claims it, through any
of these:

- `confidentialNamespaces` in the scan config (names or globs);
- a pod or workload whose RuntimeClass has a confidential handler, or one of
  the development variants;
- a node that asks for `nvidia.com/cc.mode` `on`, `ppcie` or `devtools`;
- a GPU Operator ClusterPolicy in Kata mode (`sandboxWorkloads.enabled: true`,
  `mode: kata`) with `ccManager.enabled: true` and a default mode other than
  `off`. Kata mode alone also runs ordinary Kata GPU workloads, so it is not a
  claim.

Without a claim they are listed as not applicable (`no-claim` in the report),
report nothing and do not change the exit code. If Pods, workloads, Nodes,
RuntimeClasses or the ClusterPolicy could not be read and no claim was found,
the rules are skipped as not collected instead, and the scan is incomplete.
The same goes for manifest files that were not read. If a pod names a runtime
class that was not read or has an unknown handler, and nothing else makes a
claim, the report says it is not known and does not say there is none.

In a `--dir` scan only a pod or workload counts as something found in a
declared namespace (a Namespace object or a ConfigMap does not), and only a
`node.k8s.io` RuntimeClass defines a handler. A scan of files still takes the
RuntimeClass and Node objects in them as written.

What these rules cannot judge under a claim makes the scan incomplete (exit 3),
so a declared namespace does not pass as clean. That covers a pod on an unknown
handler, GPU nodes without a reported state when the operator makes the claim,
and, in a live scan, a confidential GPU Deployment, StatefulSet or DaemonSet
that wants replicas and has no pods of its own. Manifest files hold no pods and
often no Nodes, so there these last gaps are only noted: a `--dir` scan says
that a live scan judges them.
It does not cover pods
outside `--namespace`, pods in namespaces the scan leaves out (system namespaces
in a live scan, only the ones named by `--system-namespaces` in a `--dir` scan,
and in both cases a declared confidential namespace is still checked), or a key
broker that was not found.
A `--namespace` scan of another namespace than the declared ones keeps its exit
code and says they were not checked. Without a claim, and for the encryption
rules, what cannot be seen (a managed control plane, an unknown storage driver
or network plugin) is noted as not judged and the exit code stays as it was. A
value of the wrong type, such as `storageClassName: 7`, makes the scan incomplete
(exit 3).

`ordinaryHandlers` tells the rules that a handler of yours is not confidential.
Names are exact. A built-in confidential or development handler is refused, a
declared namespace still gets GPW-300 on it, and it says nothing about a
RuntimeClass that was not read. The scan prints the list and records it in the
report's `scope`.

The handler decides what counts, not the name of the RuntimeClass. Built in are
the Kata Containers 4.5.0 handlers for SEV-SNP, TDX and IBM Secure Execution
(with their NVIDIA GPU forms), the ones of the OpenShift sandboxed containers
operator, and `kata-cc` of AKS. `kata-qemu-coco-dev` and the `-debug` and
`-devkit` variants are development classes. A handler that is in no list,
`kata-remote` (peer pods) included, is not judged and the report says so. Add
your own with `confidentialHandlers`.

### The rules

| Rule | Severity | Evidence | What it reports |
| --- | --- | --- | --- |
| GPW-300 | high | configured | pod or workload in a declared namespace with no runtime class, or with a handler that is not confidential |
| GPW-301 | medium, high in a declared namespace | configured | pod on a development or debug confidential class |
| GPW-302 | medium, high for path, kernel, image, initrd, firmware, firmware_volume, jailer_path, virtio_fs_daemon or guest_hook_path | configured | confidential pod with any `io.katacontainers.config.*` annotation other than `cc_init_data`, the agent policy and the sizing ones (`default_vcpus`, `default_max_vcpus`, `default_memory`, `memory_slots`, `default_gpus`, `default_gpu_model`). That includes `kernel_params`, which some Confidential Containers guides use. Only the names are shown, high ones first, never their values. Not looked at: `io.katacontainers.enable_vcpus_pinning`, `asset_hash_type`, `container.resource.*` and `sgx.intel.com/epc`, which in the Kata 4.5.0 source change host pinning, how an annotated asset is checked, or resources, and not what the guest is built from |
| GPW-303 | medium, low on OpenShift | configured | confidential pod with neither `cc_init_data` nor an agent policy annotation. A policy built into the guest image is not visible |
| GPW-304 (experimental) | medium, high for failed or devtools on a node with confidential pods | reported by the node | `nvidia.com/cc.mode.state` failed or devtools, different from `cc.mode`, or ready while off |
| GPW-305 (experimental) | high | reported by the node | confidential GPU pod on a node whose state is not `on` or `ppcie` |
| GPW-306 (experimental) | medium, high for devtools | configured | Kata sandbox workloads with the CC manager off, or with a default mode of `off` or `devtools`, whatever the node labels say |
| GPW-307 (experimental) | medium | reported by the node | MIG or replicas on a node in confidential computing mode |
| GPW-308 | medium | configured | a key broker (Trustee) in the cluster that runs the confidential workloads. One that is not recognized is only noted |
| GPW-309 (experimental) | medium | reported by the node | one node offering both `nvidia.com/pgpu` and `nvidia.com/gpu` |
| GPW-323 | low | configured | confidential pod with an RDMA device or a secondary network |

The rules marked experimental read GPU node labels and GPU Operator settings.
They follow the vendor documentation and source code and have never run on a
cluster with confidential GPUs.

### Encryption settings

These four run without a claim and report a setting that is off. A setting
that is on does not show that data is protected.

| Rule | Severity | What it reports |
| --- | --- | --- |
| GPW-320 | low, medium with a claim | OpenShift `spec.encryption.type` unset or `identity`, or a `kube-apiserver` pod without `--encryption-provider-config`. Managed control planes and k3s show neither, and are noted as not judged. The file behind the flag is not read |
| GPW-321 | low, medium in a declared namespace | tenant PersistentVolumeClaim on a Ceph CSI or Longhorn StorageClass without `encrypted: "true"`, or on local-path. The class is the one Kubernetes would use: the `volume.beta.kubernetes.io/storage-class` annotation, then `spec.storageClassName`, then every default class. When the annotation and the field name different classes, both are judged, and an empty annotation is ignored. A `null` counts as no field, as it does for the API server. A claim that asks for no class, or names it with something that is not a string, is noted as not judged. One finding per class. Cloud and other provisioners are noted as not judged |
| GPW-322 | low, medium with declared namespaces | Cilium without WireGuard or IPsec, Calico without WireGuard, or OVN-Kubernetes without IPsec. Other network plugins are not judged |
| GPW-130 (Slurm) | low | `TLSType` is `tls/none` or unset on Slurm 25.05 or newer |

They are low because most clusters have at least one of these off: kubeadm and
OpenShift do not encrypt Secrets at rest unless asked, and pod network
encryption is off by default in Cilium, Calico and OVN-Kubernetes. With the
default `--fail-on` they do not change the exit code.

The scan reads StorageClasses, PersistentVolumeClaims, the OpenShift APIServer
and Network settings, the Calico FelixConfiguration, the Trustee operator
objects and four keys of the `cilium-config` ConfigMap. It never reads a
Secret or a key.

### What no rule covers

- GPU memory contents, and how NVLink traffic between GPUs is protected.
- InfiniBand, RoCE and other RDMA traffic, and secondary networks.
- Traffic within one node, and host network traffic.
- Self-encrypting drives, disk encryption of the hosts and encryption done by
  the application.
- Firmware versions, BIOS settings, and whether a CPU's confidential computing
  is really on.
- Whether an agent policy, an init data document or a key release policy is any
  good. Only its presence is looked at.
- With `--namespace`, a key broker or API server outside that namespace.

## Attestation evidence

`gpuwarden attest` checks attestation evidence: an AMD SEV-SNP report, which
the processor signs, and an NVIDIA attestation token, which NVIDIA's service
signs about a GPU. It runs offline. It does not collect evidence
and it calls neither AMD nor NVIDIA.

Results carry one of two levels. An item from the SEV-SNP report says "proven
by attestation": it leads to an AMD root built into the program. An item from
the NVIDIA token says "signed under the anchor you gave": no NVIDIA root is
built in, so it is worth what your `--nvidia-root` file is worth.

It has been tested on made-up evidence, on reports from two rented SEV-SNP VMs,
on one published SEV-SNP report, and on a token from a rented VM with one RTX PRO
6000 in confidential mode (`nvattest` 2.1.0, claims version 4.0). Other GPU
models and VMs with several GPUs have not been tried.

### A complete example

Run the first and last step on a machine you trust. Run the collection inside
the guest you want to check.

```sh
# 1. On your machine: a fresh nonce. It prints the nonce in hex and never
#    overwrites a file. Take request.bin and the hex to the guest.
NONCE=$(gpuwarden attest nonce --out nonce.json --report-data request.bin)

# 2. In the guest, with virtee snpguest: a report over your 64 bytes, then the
#    certificate. The fetch command asks AMD's key service, which learns the
#    chip ID.
snpguest report report.bin request.bin
snpguest fetch vcek pem certs report.bin

# 3. In the guest, with NVIDIA's nvattest and the remote verifier, using the
#    hex from step 1. NVIDIA's service learns which GPU it is.
nvattest --format json attest --device gpu --verifier remote --nonce "$NONCE" > token.json

# 4. Right after that, on your machine: NVIDIA's signing keys, over TLS. The
#    certificates in this file are valid for about 12 hours.
curl -sS -o jwks.json https://nras.attestation.nvidia.com/.well-known/jwks.json

# 5. On your machine, within the hour.
gpuwarden attest verify --nonce nonce.json \
  --snp-report report.bin --certs certs \
  --nras-token token.json --nvidia-keys jwks.json --nvidia-root nvidia-anchor.pem \
  --policy policy.json --json result.json
```

The `snpguest` and `nvattest` commands follow their documentation and source.
They have not been run by us.

`--nras-token` also takes the plain NRAS response
(`[["JWT","..."],{"GPU-0":"..."}]`). `--certs` takes files or folders, and may
be repeated. Only the signing key certificate (VCEK or VLEK) is taken from
them: the ASK and ARK are the built-in ones, so that a revoked ASK cannot be
brought back.

`--json` writes a new file and never replaces one. It records when the check
ran and the SHA-256 of every file that was read. If the result cannot be
written out, the exit code is 2 and the file is removed.

### The NVIDIA trust anchor

AMD's roots are built in. No NVIDIA root is: NVIDIA does not publish the root
above the keys its attestation service signs with. So you name the CA
certificate you trust with `--nvidia-root`. The result is only as good as that
certificate.

The saved key set holds the signing certificate and its intermediate. One way
to get an anchor is to take the intermediate from a key set that you fetched
yourself from NVIDIA over TLS, compare it from a second place or a second day,
and keep it:

```sh
jq -r '.keys[0].x5c[1]' jwks.json | base64 -d |
  openssl x509 -inform der -out nvidia-anchor.pem
openssl x509 -in nvidia-anchor.pem -noout -subject -enddate -fingerprint -sha256
```

That is trust in the TLS connection on the day you took it. Never take the
anchor from the party you are checking. NVIDIA replaces intermediates over
time, so a kept anchor stops matching at some point.

The signing certificate must be named `NVIDIA Attestation Service ...` by
`NVIDIA Corporation`, so that a device certificate under the same anchor cannot
sign tokens.

### Policy

A JSON file. Without one, no firmware floor, measurement, model or GPU count is
checked, and the output says so for each. An unknown or repeated field, `null`,
an empty text, an empty list or a number such as `-0` or `1e0` is an error.

```json
{
  "version": 1,
  "maxAge": "30m",
  "snp": {
    "product": "Genoa",
    "minTcb": {"bootloader": 10, "tee": 0, "snp": 23, "microcode": 84},
    "minFirmware": "1.55.29",
    "requirePlatform": ["alias-check-complete"]
  },
  "nvidia": {
    "gpus": 8,
    "hwModels": ["GH100 A01 GSP BROM"],
    "minDriverVersion": "550.90.07",
    "minVbiosVersion": "96.00.9F.00.01"
  }
}
```

The numbers only show the form. Take your floors from the vendor's security
bulletins.

| `snp` field | Meaning |
| --- | --- |
| `product` | `Milan`, `Genoa` or `Turin` |
| `minTcb` | lowest `bootloader`, `tee`, `snp`, `microcode` and, on Turin only, `fmc`. The reported, current, committed and launch TCB must all reach it |
| `minFirmware` | lowest SEV firmware, `major.minor.build` in decimal, current and committed |
| `measurements`, `hostData`, `idKeyDigests`, `authorKeyDigests` | accepted values in hex |
| `vmpl` | the VMPL the report must be asked for at. `snpguest` uses 1 unless told otherwise |
| `allowSmt` | `false` refuses a guest that allows SMT |
| `requireSingleSocket` | the guest may run on one socket only |
| `allowMigrationAgent`, `allowVlek` | accept what is refused by default |
| `cspIds` | with `allowVlek`: accepted cloud providers, each the exact string in the VLEK certificate. A VCEK report fails, as it belongs to no provider |
| `requirePlatform` | `tsme`, `ecc`, `rapl-disabled`, `ciphertext-hiding`, `alias-check-complete` |

`maxAge` is the oldest nonce accepted, one hour by default. `--max-age` can
make the policy's `maxAge` shorter and never longer. When the policy sets none,
`--max-age` replaces the hour and may be longer. A report carries no time
of its own, so this is its only age. A nonce file is not marked as used: make a
new one for every check.

Some things set in a report cannot be named in the policy, or were not. Host
data, the ID and author key digests, the family ID, the image ID, the migration
agent's report ID, the guest SVN, the mitigation vectors and the extended TCB
of report version 7 are then listed as `not checked` with their value. No floor
is compared with the extended TCB.

A debug guest and a GPU with debugging enabled or `secboot` false always fail.
No policy field changes that.

`gpus` counts GPU tokens and wants a different `ueid` in each. In NVIDIA's SDK
the `ueid` is the serial of the last certificate in the GPU's chain, which
belongs to a firmware layer and not to the chip. A GPU may have more than one
such engine, so different values do not fully prove separate GPUs. Setting
`hwModels` helps against tokens from different engines being counted together.

The `nvidia` floors apply to every GPU. VBIOS version lines differ between
models, so set `hwModels` when you set `minVbiosVersion`.

### Results and exit codes

| Code | Meaning |
| --- | --- |
| 0 | everything asked for was verified |
| 1 | the evidence fails a check |
| 2 | usage error, or the policy or the output file cannot be used |
| 3 | something needed is missing, unreadable or not judged |

For a token, 0 is only as good as the `--nvidia-root` certificate you named.

Each item is `verified`, `failed`, `not judged` or `not checked` (nobody asked)
and has a reason code. When the signature, the chain, the nonce or the age does
not pass, nothing else in that evidence counts as verified.

A policy with an `snp` or `nvidia` section needs that evidence.

| Item | What it checks | Reason codes |
| --- | --- | --- |
| `report` | size, version 2 to 5 or 7, reserved fields zero | `bad-size`, `unknown-version`, `reserved-not-zero`, `unreadable` |
| `signature` (SNP) | ECDSA P-384 with the VCEK or VLEK | `bad-signature`, `report-not-signed`, `unsupported-signing-key`, `unknown-signature-algorithm`, `no-certificate`, `several-certificates`, `certificate-unreadable` |
| `chain` (SNP) | to the built-in AMD root, certificates in date | `not-signed-by-amd`, `certificate-expired`, `pinned-roots-unreadable` |
| `chip` | the VCEK's chip ID, the product name and, from report version 3, the CPU family and model | `chip-mismatch`, `chip-id-masked`, `product-mismatch`, `unknown-cpu`, `bad-certificate-fields`, `no-chain` |
| `tcb` | the certificate's TCB is the reported TCB | `tcb-mismatch`, `unknown-tcb-format` |
| `nonce` (SNP) | report data is the nonce and 32 zero bytes | `nonce-mismatch`, `nonce-unreadable` |
| `age` | time since the nonce | `too-old`, `nonce-from-the-future`, `nonce-unreadable` |
| `requester` | the guest asked, not the host | `requested-by-host`, `unknown-vmpl`, `wrong-vmpl` |
| `debug` (SNP) | the debug policy bit is clear | `debug-allowed` |
| `guest-policy` | migration agent, SMT, sockets | `migration-agent-allowed`, `smt-allowed`, `not-single-socket`, `unknown-policy-bits` |
| `signing-key` | VCEK, or VLEK with `allowVlek` | `vlek-not-allowed`, `unsupported-signing-key` |
| `provider` | the policy's `cspIds` | `wrong-provider`, `no-certificate` |
| `family-id`, `image-id`, `migration-agent-report-id`, `guest-svn`, `launch-mitigations`, `current-mitigations`, `extended-tcb` | listed when set | `no-policy` |
| `product`, `platform`, `tcb-floor`, `firmware-floor`, `measurement`, `host-data`, `id-key`, `author-key` | the policy | `wrong-product`, `platform-feature-missing`, `unknown-platform-info`, `old-tcb`, `floor-for-another-product`, `old-firmware`, `<item>-mismatch`, `no-policy` |
| `token` | an NRAS bundle or nvattest output, strict JSON | `unreadable` |
| `signature` (token) | ES384 on every token, whatever the header asks | `alg-not-es384`, `bad-signature`, `unknown-header`, `unknown-key-id`, `no-keys` |
| `chain` (token) | to your anchor, in date, an attestation service certificate | `chain-not-to-anchor`, `certificate-expired`, `not-an-attestation-service-certificate`, `no-trust-anchor`, `no-signature` |
| `issuer` | every token names `https://nras.attestation.nvidia.com` as its issuer | `wrong-issuer` |
| `validity` | `iat`, `nbf`, `exp`, not issued before the nonce | `token-expired`, `token-not-yet-valid`, `token-older-than-nonce`, `missing-or-unknown-claim` |
| `nonce` (token) | `eat_nonce` in every token | `nonce-mismatch`, `missing-or-unknown-claim` |
| `version` | claims version 3.0 or 4.0 | `unknown-claims-version` |
| `binding` | the overall token holds the SHA-256 of each device token | `digest-mismatch`, `token-not-in-overall`, `device-token-missing`, `unknown-digest-format` |
| `overall-result` | `x-nvidia-overall-att-result` is true | `attestation-failed`, `missing-or-unknown-claim` |
| `nvattest-result` | a non-zero `result_code` around the tokens | `nvattest-failed` |
| `<gpu> debug`, `secboot`, `measurements` | `dbgstat`, `secboot`, `measres` | `bad-claim`, `claim-false`, `missing-or-unknown-claim` |
| `<gpu> evidence`, `reference-values` | the service's parse, signature, nonce, certificate and RIM claims | `claim-false`, `missing-or-unknown-claim` |
| `<gpu> certificates` | certificate and OCSP status of the three chains | `bad-claim`, `certificate-revoked`, `claim-false`, `missing-or-unknown-claim` |
| `<gpu> ocsp-freshness` | listed when the token omits the two freshness fields, which NVIDIA's service does not send today | `not-in-token` |
| `<gpu> warnings` | no warning, error or mismatch claim | `problem-reported` |
| `gpu-identity` | every GPU token has a different `ueid`, a decimal number | `repeated-gpu`, `missing-or-unknown-claim` |
| `<gpu> hwmodel`, `driver-floor`, `vbios-floor`, `gpu-count` | the policy | `wrong-hwmodel`, `old-driver`, `old-vbios`, `unreadable-version`, `missing-or-unknown-claim`, `wrong-gpu-count`, `no-policy` |
| `<gpu> device` | a token that is not for a GPU | `not-a-gpu-token` |
| `evidence` | the policy asks for evidence that was not given | `missing` |

A claim or signature that could not be counted shows
`rests-on-unverified-evidence`.

The two OCSP freshness claims are the one thing that can be missing from a
result with exit code 0. They are `not checked` because the service does not
send them, not because nobody asked. If they are there and false, the result
fails.

A real token from NVIDIA's service with claims version 4.0 passed in December
2026. The SDK's own 4.0 writer leaves out the two `rim-schema-validated` claims, so a token made that
way ends with exit code 3.

### What a verified result does not show

- That your workload runs inside the guest the report describes.
- That the GPU in the token belongs to that guest. Nothing in either piece of
  evidence ties them together.
- That the evidence was not relayed from another genuine machine.
- Whether the GPU's confidential computing mode is on. NVIDIA's claims guide
  lists no claim that says so.
- Protection against known physical attacks on this hardware.
- That no certificate was revoked. No revocation list is read. For the GPU you
  have what the token said when it was signed.
- With a VLEK, which chip signed.

The NVIDIA claims are statements about the GPU report by whoever signed the
token. They are NVIDIA's service's only as far as your anchor is. Raw
GPU reports, Intel TDX quotes, NVSwitch tokens and the output of the nvattest
local verifier (it is not signed) are not verified.

### Where the formats come from

AMD publication 56860 (SEV-SNP firmware ABI, revision 1.60) and 57230 (VCEK
certificate and key service, 1.05). NVIDIA's claims guide and the source of
NVIDIA/attestation-sdk. The built-in AMD certificates come from
`kdsintf.amd.com/{vcek,vlek}/v1/<product>/cert_chain`; their SHA-256
fingerprints are in `internal/attest/roots_test.go` and match the copies in
google/go-sev-guest and confidential-containers/trustee.

## Slurm

```
bin/gpuwarden scan --slurm                                  # live, run on a host with scontrol
bin/gpuwarden scan --slurm-dir test/fixtures/slurm/bad      # saved output, offline
```

`--slurm` runs `scontrol show config`, `scontrol show partition -a -o` and
`scontrol show node -a -o` (each with a 30 second timeout), then reads
`cgroup.conf`, `gres.conf` and, with `namespace/linux`, `namespace.yaml` from
the directory of the `SLURM_CONF` path the
config reports (`/etc/slurm` if it prints none), only if they are readable. It
never writes and never submits a job. If the files cannot be read, the cgroup
section of `scontrol show config` stands in for `cgroup.conf`.

`--slurm-dir <dir>` reads the same things saved as text, with these names:

| File | Content |
| --- | --- |
| `scontrol-show-config.txt` | `scontrol show config` |
| `scontrol-show-partition.txt` | `scontrol show partition -a -o` |
| `scontrol-show-node.txt` | `scontrol show node -a -o` |
| `cgroup.conf` | the file (optional if the config shows the cgroup section) |
| `gres.conf` | the file (optional: an extra hint about which nodes have GPUs, and GPW-123 reads `DmemRegion` in it) |
| `namespace.yaml` | the file (needed when `NamespaceType` is `namespace/linux`) |
| `pam.d/`, `sshd_config`, `sshd_config.d/`, `access.conf`, `access.d/` | optional, from a compute node (see [SSH logins on compute nodes](#ssh-logins-on-compute-nodes)) |
| `apptainer.conf`, `singularity.conf`, `enroot.conf`, `enroot.conf.d/`, `plugstack.conf`, `plugstack.conf.d/` | optional, from the nodes (see [Container tools on the nodes](#container-tools-on-the-nodes)) |

Save with `-a`. Without it, `scontrol` leaves out hidden partitions, and those
closed to your groups, unless you are a Slurm operator or administrator, and a
partition that is not in the file cannot be checked. Files saved without `-o`,
with a record over several lines, are read too.

A last line without a line break in one of the three `scontrol` files may be
cut off. It is not used, and the rules that read that file are reported as
partly judged.

A source that is missing or fails skips only the rules that need it. The scan
then exits 3 unless you pass `--allow-skipped`, as on Kubernetes. Exit codes,
`--fail-on`, `--rules` and `--json` work as for the other scans. The JSON
report is schema version 1 with `platform: "slurm"`.

The Slurm rules live in `pkg/rules/slurm.yaml` and are numbered from GPW-100:

| Rule | Severity | What it flags |
| --- | --- | --- |
| GPW-100 | critical | `ConstrainDevices` is not yes in cgroup.conf and GPUs exist |
| GPW-101 | medium | `ProctrackType` is not `proctrack/cgroup` |
| GPW-102 | high | `TaskPlugin` has no `task/cgroup` |
| GPW-103 | high, medium when `ConstrainDevices=yes` and `task/cgroup` are in place | a partition with GPU nodes has neither `OverSubscribe=EXCLUSIVE` nor `ExclusiveUser=YES` (from 26.05: `Exclusive` is `NO`), so users share nodes. With devices still fenced per job each job sees only its own GPUs, which is why it drops to medium. GPW-112 is about who may submit, GPW-103 about sharing the node |
| GPW-104 | medium | no `CR_*_MEMORY` in `SelectTypeParameters` with GPU partitions |
| GPW-105 | low | no `Epilog` (or `Epilog[0]`, `Epilog[1]`, ...) with GPU partitions |
| GPW-106 | medium | `AccountingStorageEnforce` has neither `limits` nor `all` |
| GPW-107 | medium | `NamespaceType` (`JobContainerType` before 25.11) has no isolating plugin such as `namespace/tmpfs`, `namespace/linux` or `job_container/tmpfs` (shared /tmp) |
| GPW-108 | medium | `PrologFlags` has no `Contain` (ssh sessions escape the job cgroup) |
| GPW-109 | medium | `PrivateData` lacks `jobs`, `usage` or `users` |
| GPW-110 | high | GPU nodes expose `shard` or `mps` GRES (a GPU shared between jobs). One finding for each node, shown as one line in text and HTML from six nodes on |
| GPW-111 | medium | `ConstrainRAMSpace` or `ConstrainCores` is not yes in cgroup.conf |
| GPW-112 | medium | a GPU partition has no `AllowAccounts` or `AllowGroups` limit and is not exclusive per user |
| GPW-113 | high | the `SLURM_VERSION` of `scontrol show config` has published security flaws (see [Known-vulnerable versions](#known-vulnerable-versions)) |
| GPW-114 | medium | Slurm metrics are on and can be read without a login (see [Metrics without a login](#metrics-without-a-login)) |
| GPW-115 | high | Apptainer or SingularityCE lets the kernel mount ext file system images that users wrote |
| GPW-116 | medium, low for the encrypted image path alone | the same for squashfs images |
| GPW-117 | high | `ENROOT_DATA_PATH` is one directory for every user |
| GPW-118 | high | `ENROOT_CACHE_PATH` or `ENROOT_CONFIG_PATH` is one directory for every user |
| GPW-119 | medium | Pyxis has its `runtime_path` under a directory every user can write |
| GPW-120 | high | a user with no job on a compute node can log in over ssh (see [SSH logins on compute nodes](#ssh-logins-on-compute-nodes)) |
| GPW-121 | high | a user with a job can get an ssh session outside it |
| GPW-122 | low | `pam_slurm_adopt` lets a login in when it fails |
| GPW-123 | medium | From Slurm 26.11: nodes have `shard` GRES and `ConstrainDeviceMemory` or `ConstrainDevices` is not `yes`, or `TaskPlugin` has no `task/cgroup`. One finding for each node ([isolation settings](#slurm-isolation-settings)) |
| GPW-124 | medium | `NamespaceType=namespace/linux` and `namespace.yaml` leaves `/tmp` or `/dev/shm` shared on a node ([isolation settings](#slurm-isolation-settings)) |
| GPW-130 | low | no TLS for Slurm's own traffic (see [Encryption settings](#encryption-settings)) |

GPW-103 follows the Slurm documentation: with `select/cons_tres`, jobs of
different users share a node by default, even with `OverSubscribe=NO`.
`YES` and `FORCE` are about cores, and GRES such as GPUs are not
oversubscribed. This is still to be confirmed on the Soperator lab.

The keys and values the rules read were checked in the
[SchedMD/slurm](https://github.com/SchedMD/slurm) source at the release tags
24.05.0 and 24.05.8, 24.11.0 and 24.11.7, 25.05.0 and 25.05.9, 25.11.0 and
25.11.9, 26.05.0 and 26.05.6, and 26.11.0 and 26.11.1. The differences that
matter:

| Output | Releases | Form |
| --- | --- | --- |
| `Epilog`, `Prolog` | 23.11 and older | one line, `Epilog = (null)` when unset |
| | 24.05 and newer | `Epilog[0]`, `Epilog[1]`, ..., no line when unset |
| job isolation plugin | up to 25.05 | `JobContainerType` |
| | 25.11 and newer | `NamespaceType`, plugins `namespace/tmpfs` and `namespace/linux`; the old names still load and are printed as written |
| partition exclusivity | up to 25.11 | `ExclusiveUser=YES` or `NO`, `OverSubscribe=EXCLUSIVE` |
| | 24.05 and 24.11 | `ExclusiveTopo=YES` counts as exclusive with `TopologyPlugin=topology/block` only; no other topology plugin acts on it |
| | 25.05 to 25.11 | `ExclusiveTopo=YES` is not judged: a `topology.yaml` replaces `TopologyPlugin`, which is still printed |
| | 26.05 and newer | `Exclusive=NO`, `NODE`, `USER` or `TOPO`; `OverSubscribe` no longer says `EXCLUSIVE` |
| `SelectTypeParameters` | all checked | no line when unset |
| cgroup settings in `scontrol show config` | all checked | `yes` or `no`, always printed; `ConstrainDeviceMemory` is new in 26.11 (GPW-123) |

The other values the rules read (`ProctrackType`, `TaskPlugin`, `PrologFlags`,
`PrivateData`, `AccountingStorageEnforce`, `SLURM_CONF`, `SLURM_VERSION`, the
node `Gres` and the partition `Nodes`, `AllowAccounts` and `AllowGroups`) have
the same names and format across those tags.

A setting that cannot be judged is neither a finding nor a clean result. That
happens when:

- a line a release always prints is missing from the config, or a node record
  has no `Gres` or a partition record no `Nodes` (both are `(null)` when empty);
- a partition says nothing known about exclusivity, `Exclusive` and an older
  key disagree (`Exclusive=TOPO` with `OverSubscribe=YES` or `FORCE` too), or
  `ExclusiveTopo=YES` comes with a topology that is not known (release 25.05 or
  newer or unreadable, no or an unknown `TopologyPlugin`, or a partition with
  its own `Topology`);
- the partition output has a `Nodes=` line without a `PartitionName=` header;
- the isolation plugin is not one the rules know (`tmpfs`, `linux`, `none`,
  `cncu`);
- the meaning of a line left out when unset depends on the release, and the
  release is unreadable, newer than 26.11 or, for `Epilog`, older than 24.05;
- a setting left out of `cgroup.conf` is on a release newer than 26.11. On an
  unreadable release the default, `no` on every checked release, still applies;
- `cgroup.conf` has an `Include` line that can change a setting. The included
  files are not read. A setting written after the last `Include` line is judged,
  since the last value wins, and so is one that the cgroup section of
  `scontrol show config` prints. To judge a saved folder, save that section, or
  put the included lines into the copy of `cgroup.conf`.

These cases are printed
under "Settings not judged" and appear in `notes` with reason
`setting-unknown`. They make the scan incomplete: it exits 3 unless you pass
`--allow-skipped` (a finding at or above `--fail-on` still exits 1).

On a release outside 24.05 to 26.11, or an unreadable one, every rule that
reads a setting is also listed under "Slurm release not checked", with reason
`release-unchecked`. That is information only and does not change the exit
code. Values printed in a known form are still judged.

The `test/fixtures/slurm/current-good` and `current-bad` directories are
synthetic, written from the 26.11.1 source. Of these releases, 24.11.5 and
25.11.9 have run for real, see below.

`bin/gpuwarden rules` lists them with the Kubernetes rules. A Slurm scan only
runs the Slurm rules, and Kubernetes scans do not run them.

Partition rules (GPW-103, GPW-104, GPW-105, GPW-112) fail closed when they cannot tell
which nodes a partition has. `Nodes=ALL` (any case) means every collected node.
A `Nodes` value with a piece that cannot be read (`gpu[x-y]`, `gpu[05-01]`, an
unbalanced bracket), or a `gres.conf` GPU entry with no usable `NodeName`,
makes the partition count as a GPU partition whenever the cluster has any GPU
node. The rule still produces a finding, and GPW-103 says the Nodes value could
not be fully read. It never reads "unknown" as "no GPU". Unset or `(null)`
values and unrecognized yes/no values count as not set, so the rules that
check them fire. A line that is missing altogether is different, see above.

A partition or node source that is present but holds no records (an empty
file, or an error message such as `slurm_load_node error: ...`) counts as not
read, with the first line quoted in the skip detail, so the scan exits 3. A
file or command output over its limit (64 MiB for `scontrol` output, 4 MiB for
`cgroup.conf` and `gres.conf`) is never parsed partly: that source is not read.

What it does not do: it reads configuration only. It does not look at job
scripts, what an Epilog does (GPW-105 only checks that one is set), PAM setup
such as `pam_slurm_adopt`, which directories
`job_container.conf` makes private, GPU driver state, or
whether `ConstrainDevices` really holds on a node. Settings a node overrides
locally (a node specific `cgroup.conf`) are not seen.

### Slurm isolation settings

**GPU memory of shards (GPW-123).** Slurm 26.11 can limit the GPU memory of a
`shard` job with `ConstrainDeviceMemory=yes`
([cgroup.conf](https://slurm.schedmd.com/cgroup.conf.html),
[sharding](https://slurm.schedmd.com/gres.html#shard_device_memory)). The rule
says nothing on older releases, which don't have the setting; GPW-110 reports
shards there. A clean result means the limit is asked for, not that it works:
it needs cgroup/v2, Linux 6.14 or newer and a GPU driver that uses the `dmem`
controller. The files only show part of that: `CgroupPlugin=cgroup/v1` or
`disabled`, and `DmemRegion=off` for a GPU in `gres.conf`, are reported. Kernel
and driver are not seen. It does not cover `mps`, and it gives no fault
isolation, so GPW-110 stays.

With `CgroupPlugin=autodetect`, which is the default, the files don't show
whether a node runs cgroup/v2. Without `gres.conf`, or with an `Include` line in
it, `DmemRegion=off` could be where the scan does not look. In these cases the
scan lists the rule as not covered, so it does not read as passed. Set
`CgroupPlugin=cgroup/v2` to say what the nodes run. A setting that an `Include`
line of `cgroup.conf` can change is not judged, as for GPW-100.

`DmemRegion=off` on any GPU of a node with shards is reported, also on a GPU
that carries no shards. GPW-110 reports shards with the words "no memory or
fault isolation" whatever the settings are. From 26.11 the memory limit above
can apply, and faults are still not isolated.

Slurm lists limits of its own. Unified memory, such as from
`cudaMallocManaged()`, is not counted against the limit, so a job can get
around it. MIG instances are not limited: where the type of a GPU GRES is a MIG
profile such as `1g.10gb`, the scan is incomplete for this rule.

**Private directories (GPW-124).** With `namespace/linux`, the file
[`namespace.yaml`](https://slurm.schedmd.com/namespace.yaml.html) decides what
a job gets, node by node. The rule reports nodes where the plugin is off (no
`base_path`, or `none`) or where `dirs` or `dir_confs` leave out `/tmp` or
`/dev/shm`. It does not judge, and the scan is incomplete, when the file is
missing or has keys the rules don't know, when a node that would be reported
has an `init_script` or `clone_ns_script` that may mount the directories
itself, or when `dir_confs` is used before 26.05.

The process, IPC and user namespaces (`clone_ns_flags`) are not judged. They
are off unless listed, so by default jobs on one node see each other's
processes and System V IPC objects. `job_container.conf` of the `tmpfs`
plugins is not read, and neither is `namespace.yaml` from the ConfigMaps of a
Slurm cluster in Kubernetes.

**HTTP logins.** 26.11 adds `SlurmrestdHttpAuthParameters` and
`HttpAuthParameters` of `slurmdbd`. No rule reads them: left unset, the
requests that need a login are refused. GPW-114 covers the metrics of
`slurmctld`, which can be open.

Both rules were tried on a Slurm 26.11.1 built from source, on one node
without a GPU: for nine `namespace.yaml` files the findings matched what a job
saw of the node's `/tmp` and `/dev/shm`. With `ConstrainDeviceMemory=yes` that
`slurmd` only warned that the device had no `dmem` region and ran the job
without a limit. The limit itself was not tried on a GPU.

### Container tools on the nodes

GPW-115 to GPW-119 read the config files of Apptainer, SingularityCE, Enroot
and Pyxis. `lab/slurm/collect.sh` copies the ones of the host it runs on, so
run it on a GPU node or on a host with the same files. You can also copy them
into the `--slurm-dir` directory by hand, under the names they have in `/etc`:

```
cp /etc/apptainer/apptainer.conf /etc/enroot/enroot.conf /etc/slurm/plugstack.conf DIR/
cp -r /etc/enroot/enroot.conf.d /etc/slurm/plugstack.conf.d DIR/
```

Leave out what the site does not have. A live `--slurm` scan does not read
these files. Without the file of a tool, and nothing that shows it is in use,
its rules are listed as skipped (`platform`) and the exit code does not change.
That is not a clean result: copy the files of every tool you run. When something shows the tool is in use, a
missing file makes the scan incomplete: `plugstack.conf` loads Pyxis, or there
are Enroot drop-ins, and `enroot.conf` is not there. So does a file that is
there and cannot be read or does not look like the file. The scan cannot tell
that a file is from another node or out of date.

The settings and defaults were read in the source of
[Apptainer 1.6.1](https://github.com/apptainer/apptainer/blob/v1.6.1/pkg/util/apptainerconf/config.go),
[SingularityCE 4.6.0](https://github.com/sylabs/singularity/blob/v4.6.0/pkg/util/singularityconf/config.go),
[Enroot 4.2.1](https://github.com/NVIDIA/enroot/tree/v4.2.1) and
[Pyxis 0.24.0](https://github.com/NVIDIA/pyxis/tree/v0.24.0), and older
releases where they differ.

| Rule | Unsafe | Default | Safe |
| --- | --- | --- | --- |
| GPW-115 | `allow setuid-mount extfs = yes` (Apptainer), `allow kernel extfs` not `no` (SingularityCE) | safe in Apptainer (`no`), unsafe in SingularityCE (`yes`) | `no` |
| GPW-116 | a kernel squashfs mount of a user's image: `allow setuid-mount encrypted` not `no`, `allow setuid-mount squashfs = yes` (or `iflimited` with a limit), `allow kernel squashfs` not `no` | unsafe in both: Apptainer has `encrypted = yes`, SingularityCE `squashfs = yes` | Apptainer: `encrypted = no`, and `squashfs` at `iflimited` or `no` |
| GPW-117 | `ENROOT_DATA_PATH` without the user in it | safe: under the home directory | a directory per user that others cannot create first |
| GPW-118 | the same for `ENROOT_CACHE_PATH`, and an `ENROOT_CONFIG_PATH` that users can write | safe: under the home directory | the same |
| GPW-119 | Pyxis `runtime_path=` under `/tmp`, `/var/tmp`, `/dev/shm`, `/run/lock` or `/var/lock` | safe: `/run/pyxis` | the default |

**Kernel mounts (GPW-115, GPW-116).** In setuid mode the tools can mount images
with the kernel's file system drivers. A user who writes the image chooses what
those drivers parse, and the
[Apptainer config](https://github.com/apptainer/apptainer/blob/v1.6.1/pkg/util/apptainerconf/config.go)
names that risk next to these options. This is exposure, not a known flaw on
your nodes. It only matters where the setuid starter is installed (in
Apptainer's packages that is `apptainer-suid`), and no config file shows that.
`allow setuid = no` closes both rules.

Encrypted SIF images have an option of their own. With
`allow setuid-mount encrypted` at its default, `yes`, Apptainer opens such an
image with device-mapper and mounts the squashfs inside with the kernel, also
when `allow setuid-mount squashfs = no`
([source](https://github.com/apptainer/apptainer/blob/v1.6.1/internal/pkg/runtime/engine/apptainer/container_linux.go)).
That is what the option is documented to do. A user can build the image on a
machine of their own, where they are root. So a packaged Apptainer config is
reported, as `low` because it takes the starter. `allow container encrypted =
no` closes it too.

The `limit container owners`, `groups` and `paths` settings apply to every
image the tool loads
([source](https://github.com/apptainer/apptainer/blob/v1.6.1/internal/pkg/runtime/engine/apptainer/prepare_linux.go)).
`owners` or `groups` naming `root` alone keep both rules quiet. The owner limit
only compares who owns the image file, so an ordinary user in the list runs
images of their own. A path under `/tmp`, `/var/tmp`, `/dev/shm`, `/run/lock`
or `/var/lock`, or `/` or `/home` themselves, limits nothing. For any other
owner, group or path the scan does not know who gets through: GPW-116 notes
that, and GPW-115 still reports the option, which is off by default for a
reason. The limit state is part of the GPW-115 fingerprint, so accepting one
finding does not hide a later, worse one. `ecl.toml` is not read, and the scan
says so where it would matter.

An older release does not read a newer option, and setting it changes nothing
there. The scan takes the release from the comments of the packaged file:

- Apptainer up to 1.1.7 has no `setuid-mount` options and always mounts with the
  kernel. From 1.1.8 to 1.2 squashfs defaults to `yes`, and `iflimited` came in
  1.3. On 1.1.8 to 1.2 an ext image is refused, not mounted through FUSE.
- SingularityCE reads `allow kernel squashfs` and `extfs` from 3.11.2.

A file without those comments is not judged where the release decides. Apptainer
1.7 also reads `conf.d/*.conf`. Those drop-ins are not read, and a saved
`conf.d` with settings makes the scan incomplete.

**Enroot paths (GPW-117, GPW-118).** Enroot unpacks containers into the data
path, takes a layer that is already in the cache
[without checking it again](https://github.com/NVIDIA/enroot/blob/v4.2.1/src/docker.sh),
and [runs the hooks](https://github.com/NVIDIA/enroot/blob/v4.2.1/src/runtime.sh)
it finds under the config path. Only `$VAR`, `${VAR}`, `$(id -u)`, `$(id -un)`,
`$(id -g)`, `$(id -gn)` and `$(whoami)` are read as the user, group or job.
Other forms, such as `${USER:-all}`, and paths with a `..` part are not judged.
`ENROOT_SYSCONF_PATH`, where Enroot also looks for hooks, is judged like the
config path.

A per user path is clean under the home directory, `/run`, `/var/lib`, `/opt`,
`/usr` or `/etc`. Elsewhere the scan notes that it does not see who can create
the directories above the user's own. It also notes a per group path: the group
may well be the tenant, but its members are not in these files. A per user
path under `/tmp`, `/var/tmp`, `/dev/shm`, `/run/lock` or `/var/lock` is not
judged and makes the scan
incomplete: another user can create it first unless a prolog does, or each job
has its own `/tmp`.

As in Enroot, the first value that does not come out empty wins, across
`enroot.conf.d`. A value that depends on a variable which may be unset leaves
the next one in play, and a last line without a newline is not read
([source](https://github.com/NVIDIA/enroot/blob/v4.2.1/enroot.in)). The worst
value that can take effect is judged, and a finding about a later one says
which variable has to be unset. Users can change these settings for
themselves with environment variables. Jobs started through Pyxis cannot
change the cache, data and runtime paths that way, but can change the config
path
([source](https://github.com/NVIDIA/pyxis/blob/v0.24.0/pyxis_slurmstepd.c)).

A fixed data or cache path that other users cannot write makes Enroot fail for
them rather than leak. The scan reports it anyway, because it does not see
permissions. The config path is only read, so a fixed one is reported only
in a directory every user can write, is clean under `/etc`, `/usr` and
`/opt`, and is noted elsewhere.

**Pyxis (GPW-119).** Pyxis puts temporary image files in
`<runtime_path>/<uid>` and
[accepts a directory that already exists](https://github.com/NVIDIA/pyxis/blob/v0.24.0/pyxis_slurmstepd.c),
whoever owns it. `slurmd` creates `runtime_path` itself when it starts, so for
a subdirectory such as `/tmp/pyxis` a user has to get there first, for example
after a cleanup of `/tmp`. A path outside `/run`, `/var/lib`, `/opt`, `/usr`
and `/etc` is noted. The `include` lines of `plugstack.conf` are followed as
[Slurm does](https://github.com/SchedMD/slurm/blob/slurm-25-11-9-1/src/common/spank.c)
for files in `plugstack.conf.d`. An include of anything else makes the scan
incomplete. Every Pyxis line is judged: Slurm 25.11.9 means to load a plugin
once, but its check compares two copies of the name by address, so a second
line loads too. With more than one, the scan notes that it does not judge which
`runtime_path` takes effect.

**Left alone on purpose.** `user bind control`, `mount dev`, `mount home`,
`ENROOT_RESTRICT_DEV` and the like decide what a user sees of the host inside
their own container. File permissions and the job's device limits still apply
there, so they do not separate one user from another. `ENROOT_RUNTIME_PATH`
and `ENROOT_TEMP_PATH` are not judged.

Two rules were tried on an Ubuntu 24.04 VM with Apptainer 1.6.1, Enroot 4.2.1
and two test users, without Slurm (`lab/gpu/hpc-containers.sh`):

- With one data path for every user, one user read a file in the other's
  unpacked container. With the user in the path it was refused.
- With `allow setuid-mount extfs = yes` the kernel mounted a user's ext3 image.
  With the packaged config it went through FUSE.
- With `allow setuid-mount squashfs = no` and `encrypted` unset, the kernel
  mounted the squashfs of an encrypted SIF from a device-mapper device. With
  `encrypted = no`, Apptainer refused the image. The image was built by root,
  standing for a user's own machine.

The findings followed each.

All five rules were also tried on a one node Slurm 25.11.2 from the Ubuntu
26.04 packages, with Apptainer 1.6.1, Enroot 4.2.1 and Pyxis 0.24.0 (built from
its release source), in an emulated VM without a GPU. For each rule the setting
it reports was set, the files were collected with `lab/slurm/collect.sh` and
scanned, and the finding was there. With the recommended value it was gone, and
a job with `apptainer exec`, one with `--container-image` and one with `enroot
start` still ran. This compared settings with findings only. It did not try
what one user can do to another. To run Enroot there took the `enroot+caps`
package and `kernel.apparmor_restrict_unprivileged_userns=0`.

The SingularityCE settings, the older releases and Apptainer's `conf.d`
drop-ins were tried on example files only.

### What has run on a real Slurm

Slurm 25.11.9, built from source, and 24.11.5 from the Debian packages, both
in containers on one machine. The GPUs were made-up device files, so nothing
here says anything about a GPU or its driver.

- On both: the Slurm scan (live on 24.11.5, from saved output of 25.11.9), the
  export script with `sacct`, and `correlate` on its files.
- On 25.11.9: `correlate` with `scontrol -d show job --json` and `scontrol
  listpids`, the Prolog, Epilog and health check hooks, and NHC.

`Include` lines were tried on 26.11.1, built from source, with `slurmctld` in a
container: relative and nested paths (read from the folder of `slurm.conf`),
`%c` (the cluster name in lower case), an include that changes `TaskPlugin`, one
in `cgroup.conf`, a missing file and lines Slurm refuses. Where Slurm started,
the live scan, the saved scan and `node-check` agreed with `scontrol show
config`. A saved folder without the cgroup section left the settings that an
include can change as not judged.

Not run: the export under a real cron or systemd timer, the NHC line that only
logs, and private `/dev/shm` or `/tmp` (`job_container/tmpfs`,
`namespace/tmpfs`) with jobs running.

One more check used a real GPU: a single node with Slurm 25.11.9 and an A100. A
job submitted without `--gres` could open the GPU with `ConstrainDevices=no`
and could not with `yes`. GPW-100 and `node-check`, run in the job's Epilog,
agreed with what the job could do.

On 2026-12-27 the scan ran on Slurm 25.11.9 with two nodes that had an A100 each.
GPW-100 to 112 and 114 reported a wrong configuration and were quiet on the right
one. GPW-130 reported both, because neither had TLS set up, and GPW-113 neither,
because all nodes ran one Slurm version. `correlate` judged a recording of the jobs there
([results](CORRELATE.md#what-ran-on-a-slurm-lab-with-gpus)).

### Metrics without a login

Slurm 25.11 added HTTP metrics on the slurmctld port (`GET /metrics/jobs`,
`nodes`, `partitions`, `scheduler` and `jobs-users-accts`, the last one with
user and account names). GPW-114 is medium: the data is read only and holds no
job content, but it shows tenants each other's names and activity, and every
request takes locks inside slurmctld.

If you collect these metrics, `gpuwarden correlate --slurm-metrics` can use
them to notice jobs that are missing from the `sacct` output
([Slurm metrics](CORRELATE.md#slurm-metrics)). It does not need the endpoint to
be open to more users, and you should not open it for that.

The rule reads `scontrol show config` only. The first row that matches decides.
"set" for `PrivateData` means any value other than `none`, including `events`
and `accounts`, which hide nothing else in slurm.conf but still close the
metrics.

| `SLURM_VERSION` | Settings | GPW-114 |
| --- | --- | --- |
| older than 25.11 | no `MetricsType` line | not applicable |
| any other or unreadable | no `MetricsType` line | not judged |
| any | `MetricsType = (null)` | clean |
| any | `CommunicationParameters` has `disable_http` | clean |
| 25.11 | `PrivateData` set | clean (every request is refused) |
| 25.11 | `PrivateData = none` | finding |
| not 25.11 | `MetricsAuthUsers` set | clean |
| any | no `PrivateData` line | not judged |
| not 25.11 | no `MetricsAuthUsers` line | not judged |
| not 25.11 | `PrivateData = none` | finding |
| not 25.11 | `PrivateData` set, no `MetricsParameters` line | not judged |
| not 25.11 | `PrivateData` set, `MetricsParameters` has `ignore_private_data` | finding |
| not 25.11 | `PrivateData` set, without `ignore_private_data` | clean |

On 26.05 and newer, slurmctld loads its HTTP login plugins only when
`SlurmctldHttpAuthParameters` is set (for example `jwt_key=` with the HS256 key
that signs your tokens). Without it every request that needs a login gets 401,
so `MetricsAuthUsers` or `PrivateData` closes the endpoints to everyone. With
`PrivateData` and no `MetricsAuthUsers`, only root and SlurmUser can log in.
An empty `MetricsAuthUsers=""` counts as set.

"Not judged" is printed under "Settings not judged" and appears in `notes` with
reason `setting-unknown`, and makes the scan incomplete (exit 3 unless
`--allow-skipped`). "Not applicable" appears in `skippedRules` with reason
`platform` and does not.

The sources are the [metrics guide](https://slurm.schedmd.com/metrics.html),
[slurm.conf](https://slurm.schedmd.com/slurm.conf.html) and the slurmctld
source. The guide describes 26.05 and newer. The 25.11 behavior, where
`MetricsAuthUsers` and `MetricsParameters` do not exist, comes from the source.

The rule cannot see a firewall or network policy in front of the slurmctld
port, so a finding means Slurm itself asks for no login. It was not tested
against a running controller.

### SSH logins on compute nodes

A user with a job on a node should be able to ssh there and land inside the
job. Everybody else should be refused.
[`pam_slurm_adopt`](https://slurm.schedmd.com/pam_slurm_adopt.html) does both,
when the PAM stack of sshd lets it. Save these from one compute node into the
`--slurm-dir` folder:

```bash
cp -rL /etc/pam.d DIR/pam.d          # -L: links must be followed
cp /etc/ssh/sshd_config DIR/
cp -r /etc/ssh/sshd_config.d DIR/
cp /etc/security/access.conf DIR/    # and access.d, if pam_access is used
```

The scan runs the account and session stacks the way Linux-PAM does, with
their control values, `include`, `@include` and `substack` lines. It asks what
happens to a tenant: a user with a uid of 1000 or more, once as an account of
`/etc/passwd` and once as an account that only a directory has. A module the
scan does not know may return anything, so the scan tries every result that the
line treats apart. `pam_sss` and `pam_ldap` are taken not to know the accounts
of `/etc/passwd`: they return `user_unknown` for them, or `ignore` with
`ignore_unknown_user`. `pam_env` has an account function that only fails.

What the users and groups in `access.conf` and `pam_succeed_if` are is decided
by what the stack does. If a user with a job and on none of the lists gets in,
the lists name admins, and nothing else is read into them. If that user is
refused, the lists are the gate and a tenant can be on them: a user with no job
who gets in through them is GPW-120, also when that takes more than one group.
Name your admins to say which names that is fine for:

```bash
gpuwarden scan --slurm-dir DIR --ssh-admins wheel,ops
```

| Rule | Reports |
| --- | --- |
| GPW-120 | a user with no job can log in: `UsePAM` is not yes, the module is missing, an earlier line such as `sufficient pam_localuser.so` ends the stack before it, its refusal is discarded (`optional`, `sufficient`), `action_no_jobs=ignore`, `service=` is not sshd, or `access.conf` lets everybody in |
| GPW-121 | a user with a job can get a session outside it: the session stack runs `pam_systemd` or `pam_elogind`, only the older `pam_slurm` is used, `action_unknown=allow`, or `AuthenticationMethods` has `keyboard-interactive` |
| GPW-122 | `action_adopt_failure` or `action_generic_failure` lets the login in when the module fails. Both do by default |

`PrologFlags`, `ProctrackType` and `TaskPlugin`, which the module needs too, are
judged by GPW-108, GPW-101 and GPW-102.

Without `sshd_config` and `pam.d` the three rules are listed as skipped and the
exit code does not change. With one of them, what is missing or not understood
makes the scan incomplete: a file that an include names, a link that leads out
of the folder, `access.conf` when `pam_access` decides, or a module the scan
does not know when the answer depends on it. The same goes for these:

- `pam_access` with `fieldsep=`, `listsep=` or `accessfile=`, and netgroups,
  hosts or origins other than `ALL`, `LOCAL`, `cron`, `crond` and `atd` in
  `access.conf`.
- `pam_succeed_if` with a test other than `uid`, `service`, `user`, `name` or
  `login`, and `pam_localuser` with `file=`.
- `pam_listfile` with `onerr=succeed`, `apply=` or an item other than `user` or
  `group`.
- A control value in brackets that Linux-PAM would not parse.

One `Include` of the stock `sshd_config` of RHEL,
`/etc/crypto-policies/back-ends/opensshserver.config`, is taken to set
algorithms only and is not read. The scan notes that.

Limits:

- The files are one node's. Nodes that differ need a scan each. Files of a
  login node will give findings that do not matter there.
- No login is tried, and it is not checked that the module files are installed.
  A line that starts with `-` is read as if its module were there.
- Who is in the groups that `access.conf`, `pam_succeed_if`, `pam_listfile` and
  `sepermit.conf` name is not checked. The scan lists this as not covered. So
  where the lists name admins, a tenant who is in one of those groups is not
  found.
- Where the lists are the gate and the way in needs a `pam_listfile` list, the
  scan says it cannot judge it: the list is not read.
- `/etc/nologin` is taken not to exist.
- A `Match` block that sets `AuthenticationMethods` with
  `keyboard-interactive` makes the scan incomplete: who it matches is not
  judged. `sshd` does not allow `UsePAM` in a `Match` block.
- A node with the module's default options and no other problem gives only
  GPW-122, which is low. The failures it is about were not reproduced on a real
  node. `action_generic_failure` is used when the module finds no node name.
  Slurm 23.02 and older do not fall back to the host name there, so by their
  source a node whose name is not in `slurm.conf` lets everybody in. That was
  not run.
- `AuthenticationMethods` is judged only where it names
  `keyboard-interactive`. `KbdInteractiveAuthentication yes` alone is not.

The rules were compared with logins on a test node: Debian 13 in a container,
OpenSSH 10.0, Slurm 24.11.5. No production cluster, no other distribution and
no other release was tried. The findings for `action_adopt_failure`,
`action_generic_failure`, `action_unknown` and `keyboard-interactive` follow
the module's source and documentation; those failures were not reproduced.

## Slurm on Kubernetes

A `--live` or `--dir` scan of Kubernetes also judges the Slurm clusters that run
inside it, when an operator describes them with a custom resource. No name or
label makes a Slurm cluster.

| Operator | Resource | What is read |
| --- | --- | --- |
| [Slinky slurm-operator](https://github.com/SlinkyProject/slurm-operator/tree/v1.3.1) | `Controller`, `NodeSet`, `Accounting`, `RestApi` (`slinky.slurm.net`) | the ConfigMap `<name>-config`, the ConfigMaps of `configFileRefs`, the GPU requests and `extraConf` of the NodeSets |
| [Soperator](https://github.com/nebius/soperator/tree/5.0.0) | `SlurmCluster` (`slurm.nebius.ai`) | the ConfigMap `<name>-slurm-configs` |

The findings carry the ids of the [Slurm rules](#slurm) and are reported on the
custom resource. The files are parsed like those of `--slurm-dir`, and `include`
lines are followed among them. A setting that `slurm.conf` leaves out is read as
its documented default.

The scanner judges what it can read exactly, and lists the rest as not judged,
with the reason. A doubt about one part of a cluster adds a note and takes no
finding away from another part. Secrets are never read.

Nothing of a cluster is judged when:

- its main ConfigMap is not there, for example because the configuration is in
  a Secret, or the controller runs outside Kubernetes (`external: true`)
- the Controller's pod template gives `slurmctld` its own command, arguments,
  environment, `envFrom` or `postStart` hook, mounts something over
  `/etc/slurm` or `/usr/sbin`, or replaces the `slurm-etc` volume
- the input has two different definitions of the Controller

A file is not judged when it is not known what is in it:

- two ConfigMaps with the same name give it different text
- it is in `binaryData`
- a ConfigMap that the Controller projects into `/etc/slurm` (`configFileRefs`
  and the prolog and epilog script refs) is not in the input. It may replace
  any file but `slurm.conf`, which the operator refuses there
- such a ConfigMap has a `slurm.conf` of its own
- it has an `include` line that cannot be followed

The ConfigMaps are applied sorted by name and the last file wins, as the
operator and the kubelet do it.

A NodeSet that gives `slurmd` any of the things listed above for `slurmctld`,
is named in a note. The findings from the
cluster's own files stay, and the workers of that NodeSet may read something
else.

Also not judged:

- `cgroup.conf` rules when no `cgroup.conf` is in the ConfigMaps
- GPW-101 when `ProctrackType` is not set, since its default depends on the build
- GPW-103, 104, 105, 112 (partitions) and 113 (version), which only `scontrol`
  shows. Run `gpuwarden scan --slurm` inside the cluster for those
- GPU rules when neither the configuration nor a NodeSet names a GPU, and the
  workers may still see one: the cluster has GPU nodes or DRA ResourceSlices, a
  NodeSet claims devices, or `gres.conf` cannot be read

For Soperator only the ConfigMap is read. A `command` or `customEnv` that the
`SlurmCluster` or a Soperator `NodeSet` gives a daemon is not looked at, so the
findings are about the files and may not be what such a daemon reads. The same
holds for an image that ignores the files, and for mounts over other paths than
the ones above.

Input that contradicts itself makes the scan incomplete: two different
definitions under one name of the Controller or SlurmCluster, of one of its
NodeSets, or of a ConfigMap it is read from. The exit code is 3, or 1 when a
finding reaches `--fail-on`. The same object twice is one object. A list the
API server refuses makes the scan incomplete too. The rest does not, because
nothing the scanner may read would answer it. What changes a
running cluster without showing in these objects, such as `scontrol
reconfigure` with other files or an image that ignores them, is not seen. A
catalogue given with `--rules` gets no Slurm rules added.

Slurm's own pods are neither a tenant's workload nor a platform component.
Declare their namespace with `--slurm-namespaces slurm` (config key
`slurmNamespaces`) when no Kubernetes user can create objects in it. Then
GPW-034 and GPW-039 do not treat it as a tenant namespace, GPW-011 and GPW-045
do not ask it for a ResourceQuota (Slurm shares out the GPUs, see GPW-106), and
GPW-012 and GPW-013 skip its privileged containers. A privileged `slurmd` is
still GPW-004, critical: every user whose job runs there is one step from the
node. Everything else is judged as in any namespace, so GPW-010, GPW-042 and the
capability rules still report. The shared storage rules (GPW-068 to 072)
judge it too, since a volume of Slurm can reach another tenant's directory as
any other can. The scanner does not check with RBAC that no
Kubernetes user can create objects there: that is your statement, and the text
output says so and lists every finding it quieted. GPW-079 does look for who can
create pods there, and GPW-078 to 080 run in declared namespaces like anywhere
else. The JSON report lists them
in `slurmQuieted`, and `gpuwarden controls` counts the rules that skip these
namespaces as gaps. A declared name that matches
no namespace is warned about. A declared namespace that holds no Slurm cluster
is warned about too, and nothing is quieted in it. Declare the namespace of the operator itself with
`--platform-namespaces slinky`.

Two webhooks of one configuration that split pods by scheduler name
(`schedulerName ==` one name in one, `!=` in the other) are not reported by
GPW-032 and GPW-041 when everything else in them is the same, the
`namespaceSelector` included. Namespaces that neither selects are still named,
by GPW-039 for validating webhooks and by GPW-041 for mutating ones. The pairs
that slurm-bridge 1.3.1 installs select different namespaces, so they are
reported.

### Keys and daemons (GPW-078 to GPW-080)

The auth key and the JWT key of a cluster are enough to act as any Slurm user.
These rules look at who gets to them.

| Rule | Severity | Reports |
| --- | --- | --- |
| GPW-078 | high, critical for a group that holds every user | `get`, `list`, `watch`, `patch`, `delete` or `deletecollection` on a Secret with one of the keys |
| GPW-079 | high, critical for a group that holds every user | exec, attach, debug containers, pod changes, pod creation or workload writes in the namespace of the cluster, changes to the ConfigMaps Slinky loads, or `nodes/proxy` |
| GPW-080 | medium | slurmctld, slurmdbd or slurmrestd that pods of other namespaces can reach |

Slinky names the Secrets in `slurmKeyRef`, `jwtKeyRef` or `jwtHs256KeyRef` of
the `Controller` and its `Accounting`. A `SlurmCluster` names neither, so the
names Soperator 5.0.0 makes are used: `<name>-munge` and `<name>-rest-jwt-key`.
No Secret is read or listed. A reference that is missing, and an `Accounting`
that is not in the input, are listed as not judged.

GPW-078 and 079 read RoleBindings of the namespace and ClusterRoleBindings, and
report:

- service accounts and service account groups of other namespaces that are not
  platform namespaces
- the groups that hold every user, and `system:anonymous`
- users and groups that a RoleBinding in the namespace names, except `system:`
  names. This includes the people who run Slurm, if they are bound that way

Accounts of the cluster's own namespace are not reported, and neither are users
and groups of a ClusterRoleBinding, who run the whole cluster. Both are left out
on trust. When a role of theirs would match, a note names them, the accounts only
if you have not declared the namespace with `--slurm-namespaces`. The operators
read Secrets in every namespace, so declare theirs with `--platform-namespaces`.
GPW-021 and GPW-042 may report the same binding. These two rules add what it
means for one cluster.

The last two verbs on Secrets change things, and also read them.
`deletecollection` answers with what it deleted. `delete` answers with the
Secret when the caller asks to orphan its dependents or to delete them first.
A rule with `resourceNames` grants no `deletecollection`, since that request has
no name. This is read from the Kubernetes 1.36.0 source and was not tried on a
cluster.

Slinky 1.3.1 puts the ConfigMaps of `configFileRefs` and of the prolog and epilog
script references into `/etc/slurm` of the controller. `update` or `patch` on one
of them changes what Slurm runs, so GPW-079 reports it.

GPW-079 counts a rule limited by `resourceNames` when it names a pod that holds
a key. A pod of the input holds one when it mounts one of the Secrets or takes a
variable from it, or when it is a controller, database, REST, login or worker pod
by its labels. Soperator's REST pods mount none. Of the pods that are not in the
input, the Slinky controller, database and `NodeSet` pods are known by name.
Other names are listed as not judged. `nodes/proxy` reaches the kubelet, which
runs exec in any pod of its node. Only a ClusterRoleBinding grants it, and
GPW-042 reports the same grant for the whole cluster.

In a scan of files, an aggregated ClusterRole may not hold all of its rules, and
a note says so. A cluster in a system namespace is left out, with a note.

GPW-080 evaluates NetworkPolicies as [GPW-066](#open-inference-servers-gpw-066)
does, with the labels the operators set. The ports are 6817, 6819 and 6820, or
for Soperator those of `spec.slurmNodes.*.port`. A port that cannot be read is
listed as not judged.
A policy that names the namespaces it admits, such as that of the operator, is
not reported. A note names the tenant namespaces among them. In files and with
`--namespace`, the other Namespace objects may be missing, so a note also says
when a policy selects namespaces by label. Cilium and admin
policies are not evaluated, and the finding or the note says so.

What these rules do not cover, so a quiet result does not rule it out:

- `escalate`, `bind` and `impersonate`, which can lead to any of these rights
- `update` and `create` on Secrets, which replace a key and do not read it
- the Secrets that Slinky `Token` objects write, and the database password of
  `slurmdbd`
- minting service account tokens (`serviceaccounts/token`), such as one of an
  account that may read the keys
- writes to the objects of the operators (`Controller`, `LoginSet`,
  `SlurmCluster` and the like), which change what the pods run
- writes to OpenKruise StatefulSets (`apps.kruise.io`), which Soperator uses
  for the controller
- `pods/portforward` and `pods/proxy`, which reach the ports of a pod and no
  file in it
- ports of a Slinky cluster that you have changed. Only 6817, 6819 and 6820
  are judged there
- SSH to the login pods from outside the cluster

GPW-042 covers part of this list. For tenant service accounts and groups it
reports `escalate`, `bind`, `impersonate`, minting service account tokens,
port-forward, writes to every resource of an API group such as
`slinky.slurm.net`, and changes to NetworkPolicies.

### What was tested

- Run: Slinky slurm-operator, slurm and slurm-bridge charts 1.3.1 (Slurm
  26.05.6) in a `kind` cluster without GPUs, with GPU capacity written into the
  node status. The settings judged matched `scontrol show config`.
- Run: slurm-operator and slurm charts 1.3.1 on a k3s node with an A100. With
  `ConstrainDevices=no` a job without a GPU request opened the GPU and GPW-100
  reported it. With `yes` the job was refused and GPW-100 was silent.
- Read only, not run: Soperator 5.0.0, from its source.
- Run: GPW-078 to 080 against Slinky slurm-operator 1.3.1 on a k3s cluster. A
  default install gave GPW-080 for slurmctld and slurmrestd, and a pod of another
  namespace connected to slurmctld. With a NetworkPolicy the finding was gone and
  the connection failed. A RoleBinding on Secrets gave GPW-078, and one on
  `pods/exec` gave GPW-079. The other cases ran on manifests in tests only.
- CoreWeave SUNK is not public, and its configuration is not read.

### One GPU, two schedulers (GPW-081)

Kubernetes counts the GPUs that pods request. A Slurm worker pod that can open a
GPU without requesting it is not in that count, so the kubelet can give the same
GPU to another pod while Slurm runs a job on it. GPW-081 reports the node, once,
with severity high. It runs on a `--live` or `--dir` Kubernetes scan.

A Slurm worker is a pod with a `slurmd` container in a namespace that holds a
`Controller` or `NodeSet` of Slinky, or a `SlurmCluster` of Soperator. Both
operators make `slurmd` privileged
([Slinky 1.3.1](https://github.com/SlinkyProject/slurm-operator/blob/v1.3.1/internal/builder/workerbuilder/worker_app.go),
[Soperator 5.0.0](https://github.com/nebius/soperator/blob/5.0.0/internal/render/worker/container.go)).

The node is reported when all of these hold:

- A worker on it can open GPUs it does not hold: it is privileged, or it asks
  for devices as mounts under `/var/run/nvidia-container-devices`, or it sets
  `NVIDIA_VISIBLE_DEVICES` and requests no GPU.
- The node's `status.allocatable` has a GPU that this worker does not request.
  Each worker is compared on its own. What another pod on the node requests, a
  worker or not, is still open to it.
- No taint keeps other pods off.

A worker that requests every GPU of its node is fine, privileged or not: there
is nothing left for Kubernetes to give. The privileged pod is still GPW-004, and
it can still open every device of the node.

Slurm only hands out GPUs for which a
[GRES](https://slurm.schedmd.com/gres.html) is configured. The finding says that
both can hand the GPUs out when the worker requests one, or when the Slurm
configuration in the scan names a GPU. When a Slinky configuration was read in
full and names none, the node is listed as not judged: CPU jobs on a privileged
worker can still open the devices, which is GPW-004. When the configuration is
not known, the finding stays and says that the two can end up on the same GPUs.
For Soperator a GPU is often not known this way, because the scanner reads its
ConfigMap and not the `Gres` of its node sets. It is also not known when the
`NodeSet` that owns the worker is not in the input.

What counts as a GPU is narrower here than in the quota rules. A renamed or
shared resource counts when the sharing config that names it is in a platform
namespace, because a tenant can write a config of its own that renames anything.
Of `gpu.intel.com/` only `i915`, `xe` and `dxg` count: the other names are
memory, shares of a GPU, or the monitoring resources.

A taint counts as keeping pods off when its effect is `NoSchedule` or
`NoExecute` and its key is not `nvidia.com/gpu`, `node.kubernetes.io/*` or
`node-role.kubernetes.io/*`. Any pod author can add the toleration, unless an
admission rule stops them, and the scanner does not read admission rules. So:

- a tainted node where a pod that is not Slurm's already holds a GPU is reported
- a tainted node without one is listed as not judged, not as clean

Which pods are Slurm's is your call, not the pod's. A tenant can make a pod with
a container named `slurmd`, and a Slurm custom resource in its own namespace. So
neither takes a finding away. Only a `slurmd` pod in a namespace that you name
with `--slurm-namespaces`, and that holds a `Controller` or `SlurmCluster`,
counts as Slurm's. If your own worker requests some GPUs of a tainted or
bridged node, declare its namespace. The finding suggests it only where that
would change something.

[slurm-bridge 1.3.1](https://github.com/SlinkyProject/slurm-bridge/tree/v1.3.1)
taints the nodes Slurm also knows with `slinky.slurm.net/managed-node`, and Slurm
counts only the pods its scheduler places
([limitations](https://github.com/SlinkyProject/slurm-bridge/blob/v1.3.1/docs/usermanagement.md#limitations)).
A pod that holds a GPU on such a node is reported, with or without a worker pod,
unless it names the bridge's scheduler and has the label
`scheduler.slinky.slurm.net/slurm-jobid`, as the bridge leaves the pods it
places. The bridge's webhooks
([configuration](https://github.com/SlinkyProject/slurm-bridge/blob/v1.3.1/helm/slurm-bridge/templates/admission/webhook.yaml))
clear a preset node name on a new pod that names its scheduler and reject one
that sets the label, outside `kube-system` and the bridge's own namespace. The
scanner does not check that they run, so such pods are listed in a note.

A node with the label `scheduler.slinky.slurm.net/external-node` is one the
bridge registers in Slurm itself. It starts no `slurmd` there
([hybrid nodes](https://github.com/SlinkyProject/slurm-bridge/blob/v1.3.1/docs/native-hybrid-nodes.md)),
so the bridge taint alone reports nothing on it. This relies on tenants having
no right to change node labels, which is the normal setup. A worker pod on such
a node is still judged.

Also not judged, and listed as such:

- a worker that requests GPUs and also sets `NVIDIA_VISIBLE_DEVICES`
- a worker that sets the variable where the ClusterPolicy turns it off for
  unprivileged containers
- a variable that comes from a Secret, or from a ConfigMap that was not read
- an unprivileged worker that mounts GPU device paths and requests no GPU
- a node that was not read or has no `status.allocatable`, and an allocatable
  quantity that cannot be read
- GPUs that are handed out through DRA only, and a ResourceClaim that was not
  read
- ConfigMaps or DRA objects that the API refused
- a resource on the node that may be a GPU and is not counted: a name from a
  sharing config outside a platform namespace, an `amd.com/` name other than
  `amd.com/gpu`, or another name next to a plain GPU resource that offers none
- a pod that requests an Intel `_monitoring` resource, which opens every Intel
  GPU of the node
  ([plugin options](https://github.com/intel/intel-device-plugins-for-kubernetes/blob/v0.34.0/cmd/gpu_plugin/README.md))
- a ResourceSlice of a GPU driver that names no single node
- outside a live scan, Slurm objects with no worker that can be tied to a Node
  in the input. A manifest has no `nodeName` before its pod is scheduled
- a `slurmd` container in a namespace where no Slurm custom resource was read,
  owned by a Slinky `NodeSet`, or anywhere outside `--namespace`

Limits:

- A worker that runs outside Kubernetes, as in a hybrid setup, is seen only
  through the slurm-bridge taint.
- A worker whose container has another name is not seen.
- A variable that is set in the image is not seen, and whether the NVIDIA
  runtime runs the worker is not checked for the variable.
- Not run against a real Slinky or Soperator cluster. CoreWeave SUNK is not
  public and is not recognized.

GPW-081 is about the node. On the same worker, GPW-004 reports the privileged
container and GPW-009 the variable or mount without a request.

## InfiniBand

```
bin/gpuwarden scan --fabric-dir test/fixtures/fabric/bad     # saved files, offline
```

This scan reads files you save from an InfiniBand fabric run by upstream
OpenSM. It opens no InfiniBand device and sends nothing. It has not been run
against a real fabric. The parsers were checked against the source of
[OpenSM](https://github.com/linux-rdma/opensm) (3.3.24) and of `smpquery` in
[rdma-core](https://github.com/linux-rdma/rdma-core), and against output of
OpenSM 3.3.23 and `smpquery` on the ibsim simulator.
A differential test ran the `partitions.conf` reader next to OpenSM's own
parser and found no mismatch in 29 million generated inputs. It does not
compare memberships for files where OpenSM's result depends on leftover bytes,
which the scan marks incomplete.

| File | Content |
| --- | --- |
| `partitions.conf` | the subnet manager's partition file |
| `opensm.conf` | the subnet manager's options file (`opensm -c <file>` writes one) |
| `tenants.yaml` | which port GUIDs belong to which tenant, written by you |
| `smpquery-pkeys-<label>.txt` | optional: what `smpquery pkeys <lid> <port>` printed for one port |

**`opensm.conf` holds the fabric's keys.** GPUWarden never prints, stores or
hashes a key value, and reports each key only as zero, default or set. The
saved folder is still secret material: keep it where only the SM's
administrators can read it.

`tenants.yaml` is needed to tell tenant ports from infrastructure. It takes
port GUIDs, not node GUIDs (`ibstat -p` prints them):

```yaml
tenants:
  team-a:
    - guid: "0x0002c903000a0001"
      pkeys: smpquery-pkeys-node01.txt   # optional
  team-b:
    - guid: "0x0002c903000b0001"
infrastructure:          # subnet manager, storage, gateways
  - guid: "0x0002c90300000001"
```

List every port GUID that `partitions.conf` names, either under a tenant or
under `infrastructure`.

| Rule | Severity | What it flags |
| --- | --- | --- |
| GPW-201 | high | a tenant port is a full member of the default partition: listed as one, taken in by `ALL` or `ALL_CAS`, or holding `0xffff` in its saved table; two tenants are in one other partition with at least one side a full member, either by `partitions.conf` alone or by the ports (the saved table where there is one, the file otherwise) |
| GPW-201 | low | `ALL` or `ALL_CAS` gives full membership of the default partition, but every listed tenant port is set back to limited |
| GPW-202 | high | `m_key` is zero; `m_key` is set with `m_key_protection_level 0`, so the key can be read |
| GPW-202 | medium | `sm_key` or `sa_key` is zero or the public default 1; partition enforcement is off on the switches (the receiving adapter still checks the P_Key, so it is one of two layers) |
| GPW-202 | low | `m_key_protection_level 1`; `part_enforce` is `in` or `out` only |

GPW-201 is high and not critical because a full member can send packets to
another port, but RDMA access to its memory still needs a queue pair and a
memory key. IP over InfiniBand on that partition needs neither.

A limited member (`0x7fff` for the default partition) is normal and is not a
finding: limited members can't reach each other. For the same reason a shared
partition where storage is a full member and every tenant is limited is fine.
Two tenants that are full members of one partition, or one full and one
limited, can talk to each other, so that is reported.

GPW-202 judges the file as written. An option that is not in it has the OpenSM
default: `m_key` 0, `m_key_protection_level` 0, `sm_key` and `sa_key` 1,
`part_enforce` both. These are the same in every 3.3 release that has the
option. Command line flags such as `--smkey` and `--part_enforce` override the
file, and GPUWarden can't see them.

`partitions.conf` is read the way OpenSM reads it, which has some surprises:

- A file with no definition (empty, or only comments), or one OpenSM can't
  parse (a missing `;` is enough), leaves **every port a full member** of the
  default partition.
- Keywords and flags may be shortened (`AL=lim` is `ALL=limited`), and `guid=`
  with nothing after it means full.
- A definition without a name is named after its P_Key (four lower case hex
  digits, so `0005=0x8000` adds to the partition of `0x0005:`).
- OpenSM keeps 31 bytes of a partition name, so two definitions with a longer
  name and no P_Key are two partitions.
- A `;` at the start of a line (or two in a row) and a `;` right after an
  `mgid` with no flags make OpenSM read leftover bytes from its line buffer.
  Whether it then accepts the file depends on the lines before, so the scan is
  marked incomplete. Put the `;` at the end of a line that has something on it,
  and give the `mgid` line a flag.

A table saved before the file last changed shows up as a mismatch. Save the
tables again. Names too long to print in full, or that print alike, get a
number (`#1`, `#2`).

A `partition_config_file` in `opensm.conf` that is an absolute path to a file
named `partitions.conf` is taken to be the file you saved, and the path is
printed so you can check. Any other value leaves the scan incomplete, because
the file saved here may not be the one in use. So does
a saved table that doesn't match `partitions.conf`, and a file with more than
4096 partitions (only the first 4096 are judged).

A scan is incomplete (exit 3 without findings at or above `--fail-on`) when a
file is missing, too large or not understood, when `partitions.conf` names a
GUID that `tenants.yaml` doesn't list, when a P_Key table named in
`tenants.yaml` is missing, or when a saved table is not listed there. Size limits are 4 MiB for `partitions.conf` and 1 MiB for
each other file.

Not covered:

- Subnet managers from vendors. For UFM see
  [the next section](#infiniband-through-nvidia-ufm); switch based SMs keep
  their settings elsewhere. Options that upstream OpenSM doesn't have, such as
  `allowed_sm_guids` or per port M_Keys, are not judged.
- What the running SM holds. The files may be newer or older than its
  configuration, and only the saved P_Key tables show what a port really got.
- Hosts where tenants have root and can reach the SM, virtual functions and
  virtual GUIDs, GUIDs a tenant can change, SHARP, VS, CC and N2N keys, RoCE
  and Ethernet.
- Ports that are not channel adapters.

A `partitions.conf` or `opensm.conf` without a final line break may be cut off,
and the scan says so and is incomplete. A `partitions.conf` whose last
definition ends with `;` is taken as whole.

## InfiniBand through NVIDIA UFM

```
export GPUWARDEN_UFM_USERNAME=... GPUWARDEN_UFM_PASSWORD=...    # or --credentials-file
bin/gpuwarden collect-ufm --url https://ufm.example.net --ca-file ufm-ca.pem --out ufm-saved
$EDITOR ufm-saved/tenants.yaml                                  # which port belongs to whom
bin/gpuwarden scan --ufm-dir ufm-saved
```

**This has not run against a real UFM.** It was written from the NVIDIA UFM
Enterprise REST API Guide v6.27.1 and tried on a simulated UFM only, a local
test server with synthetic answers. Expect to find differences, and please report them.

`collect-ufm` sends GET requests and nothing else:

| Request | Used for |
| --- | --- |
| `GET /ufmRest/app/ufm_version` | whether the version is one this was written for (6.15 to 6.27) |
| `GET /ufmRest/resources/pkeys?guids_data=true` | partitions, their members and full or limited membership |
| `GET /ufmRest/resources/ports?page_number=N&rpp=1000` | host ports, to find any that no tenant or partition accounts for |
| `GET /ufmRest/resources/systems?type=switch` | which GUIDs are switches |
| `GET /ufmRest/app/smconf?param_name` | subnet manager keys, protection level, partition enforcement |
| `GET /ufmRest/app/smconf?param_name=<setting>` | `m_key_protection_level` or `part_enforce`, only when the request above left it out |

The last one is only ever asked for those two settings, never for a key. The
guide says the answer is "the value of the key" and shows no example, so a bare
JSON value and an object that holds the name are both read.

With an access token the prefix is `/ufmRestV3`.

### What is saved

Only an allowlist of fields is written, each with a fixed shape: the version
number, P_Keys, port GUIDs, membership, port names (GUID and number) and port
type, and the state of each subnet manager setting. UFM's answer about the
subnet manager holds the fabric's keys. They are reduced to zero, default or
set in memory, and the values are never written or printed. Partition names,
host names and addresses are dropped. Port GUIDs still describe your fabric, so
files are mode 600 and a new folder is mode 700.

### Logging in

Give the login in exactly one way:

- `GPUWARDEN_UFM_USERNAME` and `GPUWARDEN_UFM_PASSWORD`, or `GPUWARDEN_UFM_TOKEN`
- `--credentials-file` with `username=` and `password=` lines, or `token=`
- `--client-cert` and `--client-key`, for UFM's client certificate login

No flag takes a secret, and a secret file that others can read is refused. TLS
is always verified; `--ca-file` names a private certificate authority, and
there is no option to skip verification. Redirects are not followed, and no
proxy is used.

Use an account with as few rights as UFM allows. The user manual (v6.27.10)
names four roles, and `Monitoring_Only` is the lowest ("view the fabric
configuration"). Neither the manual nor the API guide says which role may call
these requests, so we have not confirmed that it is enough. If an input
says `HTTP 403`, that role can't read it. Avoid tokens where you can: the
manual says only System Admin users can create them.

### tenants.yaml

It takes port GUIDs (not node GUIDs), written with `0x`:

```yaml
tenants:
  team-a:
    - guid: "0x0002c903000a0001"
  team-b:
    - guid: "0x0002c903000b0001"
infrastructure:          # subnet manager, storage, gateways
  - guid: "0x0002c90300000001"
```

List every host port that UFM shows, under a tenant or under `infrastructure`.
One listed GUID accounts for one port. If two ports depend on the same GUID,
both are reported as unaccounted for.
A switch port needs no entry when UFM's system list also has its switch;
calling itself a switch port is not enough. That covers the aggregated and plane
ports of XDR switches, which UFM ties to their switch through `systemID`. The
other side of this: a port that UFM itself ties to a switch, and lists in no
partition, is not reported. A switch GUID that is a member of a partition does need an entry.
Without this file GPW-201 can't be judged and the scan says so. A `pkeys` entry,
which names a saved P_Key table for the OpenSM scan, is allowed and not read
here: what UFM lists is what gets judged.

### What is flagged

| Rule | Severity | What it flags |
| --- | --- | --- |
| GPW-201 | high | a tenant port is a full member of the default partition (0x7fff); two tenants are in one other partition and at least one side is a full member |
| GPW-202 | high | `m_key` is zero; `m_key` is set with `m_key_protection_level 0` |
| GPW-202 | medium | `sm_key` or `sa_key` is zero or the public default 1; partition enforcement is off |
| GPW-202 | low | `m_key_protection_level 1`; `part_enforce` is `in` or `out` only |

Limited members can't reach each other, so tenants that share a partition as
limited members are not flagged.

The OpenSM scan also has a low GPW-201, for a partition file that gives new
ports full membership while every listed tenant port is limited. UFM has no
documented read request that says what membership a new port gets, so this scan
can't report it.

### Saved files

The manifest records when the collection was made, which the scan prints, and a
SHA-256 of each saved file. A file that doesn't match makes the scan incomplete.
This catches mistakes, such as files of two runs in one folder. It does not
catch tampering: whoever can change a file can change the manifest too.

When UFM gives only part of an answer, the rules run on what there is and the
report says that only part was read. `--metrics` works as with the other scans.

A scan is incomplete (exit 3 without findings at or above `--fail-on`) when a
request was refused or failed, an answer was not understood, paging stopped or
did not add up, an answer repeated a key, the version is unknown, a member has no membership, the default
partition or a tenant port in it is missing from the answer, UFM shows a port
that `tenants.yaml` doesn't list, or a setting that matters is absent from the
subnet manager answer, a saved file doesn't match the manifest, or an answer
holds `site_name`, which UFM Prime and multi-site setups add. A single-site UFM
with `expose_site_name` turned on adds it too, so it also exits 3. `collect-ufm`
itself exits 3 when an input is not complete, a member without a membership and a
missing default partition included. It stops at once when the login is rejected.

The guide's example of the subnet manager answer has no
`m_key_protection_level` and no `part_enforce`. If your UFM leaves them out too,
GPW-202 stays incomplete, because assuming a value could hide a weak one.

Not covered:

- UFM's security profile (General, Bare Metal Cloud, Secured). The API guide
  documents no read request that returns it. UFM's own IB security
  verification is a POST request, so GPUWarden does not call it.
- What the switches and hosts hold. These are UFM's records and settings, not
  P_Key tables read from ports. UFM may also override `opensm.conf` values from
  `gv.cfg`.
- Logical environments and logical servers. `tenants.yaml` is the only source
  of who owns a port.
- Virtual ports, SHARP, the VS, CC and N2N keys, RoCE and Ethernet.
- `partitions.conf.user_ext`, a file of extra partitions that UFM merges into
  `partitions.conf`. The API may not show what is in it, so check it by hand.
- UFM Prime setups with several sites.

## NFS exports

```bash
bin/gpuwarden scan --nfs-dir test/fixtures/nfs/bad      # saved files, offline
```

This scan reads the export list of a Linux NFS server. GPUWarden never contacts
the server. On the server, as root, save the output of `exportfs -v` into a
folder under this name, and scan the folder:

```bash
exportfs -v > nfs-saved/exportfs-v.txt
bin/gpuwarden scan --nfs-dir nfs-saved
```

`exportfs -v` prints the exports that are active, with their options, defaults
included. `/etc/exports` is not read: it leaves defaults out, and it may not be
what is active. A file that holds `/etc/exports` lines is not accepted.

Optionally, list the machines that administer the data in `admin-hosts.yaml` in
the same folder:

```yaml
adminHosts:
  - 192.0.2.10
  - backup.example.com
  - 198.51.100.0/28
```

A client of the export list counts as one of them when it is written the same
way, or when it is an address or network inside a listed one. Names are not
resolved. A network wider than `/16` for IPv4 or `/48` for IPv6 is refused, and
so is the whole file then. Every finding that an entry held back is listed with
its export, under "What a passing setting does not cover" and in the report's
`notes`.

| ID | Severity | What is flagged |
|---|---|---|
| GPW-073 | high, medium when read only or group only | A client that is not an administration host can act as user 0 (`no_root_squash`, or `anonuid=0`), or gets the root group (`anongid=0`) |
| GPW-074 | high for read and write by everyone, else medium | An export to everyone (`<world>` or `*`, or a `/0` network), or to a very wide network: IPv4 shorter than `/16`, IPv6 shorter than `/48`, or several networks that add up to a `/15` or a `/47`. The limits are GPUWarden's choice |
| GPW-075 | low | `insecure`: requests without Kerberos may come from any source port |
| GPW-076 | low | One finding for the server, listing the exports where `sec=sys` is accepted, also next to Kerberos. The server takes the user and group IDs the client sends. This is how NFS works without Kerberos and is not a leak by itself |
| GPW-077 | medium | An exported directory holds another export, and gives some client more than that export does: write access, root, its own user IDs, a weaker security flavor, any source port or no TLS, or access that the inner export does not give at all. Declared administration hosts are left out |

About GPW-077: exports(5) says that clients may reach files outside an exported
subdirectory, and that options of nested exports may not be enforced as written.
On a test server (Linux 6.12, nfs-utils 2.8.3, NFS 3 and 4.2), a client of the
outer export wrote into an inner export that was read only and did not list it,
when both were on one file system. An inner directory on a file system of its
own stayed hidden from that client. The export list does not show file systems,
so check that before you act.

With `crossmnt` on the outer export, a file system of its own is no protection
against a client that the inner export does not list: nfs-utils hands it out
with the outer options. This was read in its source
(`support/export/cache.c`, `path_matches`), not tried on a server.

When several entries of one export match a client, GPUWarden follows
`lookup_export` in the same file: one host first, then networks, name patterns,
netgroups and `*`. Within a kind the first listed wins, not the narrowest
network. `exportfs -v` keeps that order.

What is not judged, and listed as such:

- How many machines a netgroup (`@name`), a name pattern (`*.example.com`) or
  the older `gss/krb5` form stands for.
- Whether such an entry, or a host name, holds a client of a nested export,
  where that changes the answer. No name is resolved.

A scan is incomplete (exit 3 without findings at or above `--fail-on`) when the
file is missing or holds no export, a line was not understood, the last line has
no end, an option or security flavor is not known, or `admin-hosts.yaml` can't
be read. A line with more than one client, or with one option given two values,
is also reported, and the value that gives more counts. A list so large that not
every nested export can be compared is incomplete too. A list that was cut off exactly at the end of an export looks complete,
so compare the number of lines if in doubt.

Not covered:

- What the clients are. The scan does not know which addresses belong to which
  tenant, and does not compare the list with Kubernetes volumes.
- File permissions on the server, firewalls, NFSv4 ACLs, and whether Kerberos or
  TLS is set up and working.
- `subtree_check` findings, and exports that `crossmnt` adds by itself for file
  systems mounted below an export.
- Other NFS servers (NFS-Ganesha, appliances). Their lists have other formats.

The format was taken from `utils/exportfs/exportfs.c` of
[nfs-utils 2.8.4](https://www.kernel.org/pub/linux/utils/nfs-utils/2.8.4/) and
recorded from nfs-utils 2.8.3. Older releases print the options in another order.
That order is read too, but it was not recorded from a real old server. The
client formats and options are those of
[exports(5)](https://man7.org/linux/man-pages/man5/exports.5.html).

## Lustre servers

```bash
bin/gpuwarden scan --lustre-dir test/fixtures/lustre/bad      # saved files, offline
```

This scan reads the settings of a Lustre file system that say what a client may
do. GPUWarden never runs `lctl` and never contacts a server. On every metadata
server (MDS), as root, save the output of this command into one folder, one file
per server, and scan the folder:

```bash
lctl get_param version nodemap.active 'nodemap.*.*' 'mdt.*.root_squash' 'mdt.*.nosquash_nids' > lustre-saved/$(hostname).txt
bin/gpuwarden scan --lustre-dir lustre-saved
```

Every file in the folder is read, except hidden ones and `admin-hosts.yaml`.
That optional file has the format described under [NFS exports](#nfs-exports).
Write addresses and networks in it, without `@tcp`.

| ID | Severity | What is flagged |
|---|---|---|
| GPW-083 | high | Root on a client is root on the file system: nodemaps are off and root squash is off, or a client outside the administration hosts is in `nosquash_nids`, or a nodemap keeps user 0 (`admin=1`, or an idmap entry for user 0) without a fileset |
| GPW-084 | medium | Lustre takes the user or group IDs a client sends, so root there can act as another tenant: nodemaps are off, or a nodemap has `trusted=1` or a `map_mode` that leaves IDs out, without a fileset |

How the settings were read, tried on Lustre 2.17.0 with a client of its own:

- With nodemaps off, the default, the server takes the IDs the client sends.
  Root squash stops root itself, but root can still switch to a tenant's user ID
  and read that tenant's files.
- A NID in `nosquash_nids` is not squashed. `0@lo` is the server itself.
- With nodemaps on, `admin=1` keeps user 0, and root squash still applies on
  top. `trusted=1` takes the client's IDs, whatever `admin` is.
- A fileset below the root keeps a nodemap to that folder, for the default
  nodemap too. No finding is made for it.
- With `admin=0`, client user 0 and group 0 go through the idmap, whatever
  `trusted` and `map_mode` say. With an entry for user 0 and one for group 0
  (any target), root keeps all of its powers when the user is not 0 and not the
  `squash_uid`, with root squash on too. Mapped to user 0, root squash still
  stops it. Without an entry for group 0, or mapped to the `squash_uid`, root
  has no powers. It then acts as the mapped user at most.
- `map_mode` without user IDs (such as `gid_only`) or without group IDs
  (`uid_only`) takes those IDs from the client, even with `trusted=0`.
- `enable_cap_mask` of type `set` gives its capabilities to every user of the
  nodemap. With `cap_dac_read_search`, root and every other user read every
  file. It is not judged: the scan names the capabilities and is incomplete.
  `off`, `mask` and an empty set are fine.
- A network such as `192.0.2.0/24@tcp` in `nosquash_nids` exempts all of it.
- A nodemap with `deny_mount=1`, or with no NID range, gives nobody access.
- A named nodemap whose ranges are all declared administration hosts is not
  reported, and is listed under "What a passing setting does not cover".

Where several metadata targets or several files differ, the value that gives
clients more counts, and files that differ are reported. When one file says
nodemaps are on and another that they are off, both are judged.

Each file must be complete by itself: `nodemap.active`, at least one metadata
target with `root_squash` and `nosquash_nids`, and, with nodemaps on, the
default nodemap and `admin_nodemap`, `trusted_nodemap`, `map_mode`,
`squash_uid`, `squash_gid` and `fileset` of every nodemap it names, plus
`ranges` and `idmap` for a named one. So save the whole command into one file.

A scan is incomplete (exit 3 without findings at or above `--fail-on`) when one
of those is missing or not understood, when a file can't be read, holds an error
line, an indented line that looks like a parameter, lines below a parameter that
has none, a list that is not closed, or ends in the middle of a line, when a
nodemap with clients and no confining fileset moves IDs by an offset, when a
nodemap without admin=1 has `squash_uid=0`, when `enable_cap_mask` sets
capabilities, or when the input is past a limit (4096 patterns of
`nosquash_nids`, 65536 NID ranges, about a million comparisons of the two).
Offsets were not tried far enough to judge, and Lustre 2.17 refuses
`squash_uid=0`. A nodemap kept to one folder by its fileset passes with or
without an offset.

A line inside a list can come from a client. So after a list that does not end
where it should, the rest of the file only adds to what clients get. It does not
count as a fileset, an offset, `deny_mount=1` or a complete file.

At most 262,144 steps are spent comparing exempt addresses with the
administration hosts. Past that, an address is not taken as one, and it is
reported.

Not covered:

- Filesets of two nodemaps that overlap, or that give one tenant's folder to
  another. The scan does not know which clients belong to which tenant.
- A `squash_uid`, or an idmap target of user 0, that is also the user ID of a
  tenant. Those users then act as that tenant.
- A NID range given as a network (`/24`) is printed by 2.17.0 as one address,
  and a client inside it was not placed in the nodemap. It is read as printed.
- A `root_squash` whose user ID is not 0 and whose group ID is 0.
- Kerberos and shared-secret keys (SSK). Without one of them a client's NID is
  not proven.
- Settings that are stored but not running. Only the running values are read.
- A file cut off between two parameters looks complete.
- Amazon FSx for Lustre gives no `lctl` on the server. See
  [Lustre on AWS](#lustre-on-aws) for what is read there.
- File permissions, `identity_upcall`, and the network between clients and
  servers.

The layout was recorded from Lustre 2.17.0. Releases 2.12 to 2.16 print a
fileset as a plain path, which is read too, but their output was not recorded
from a real server.

### Lustre on AWS

For Amazon FSx for Lustre, save the output of
[`describe-file-systems`](https://docs.aws.amazon.com/fsx/latest/APIReference/API_DescribeFileSystems.html)
into the folder, one file per account and region, and scan it the same way.
GPUWarden never calls AWS.

```bash
aws fsx describe-file-systems --output json > lustre-saved/eu-central-1.json
bin/gpuwarden scan --lustre-dir lustre-saved
```

GPW-083 flags a Lustre file system on which
[root squash](https://docs.aws.amazon.com/fsx/latest/LustreGuide/root-squash.html)
is off (`0:0`, or not configured, which AWS documents as off) or whose
`NoSquashNids` holds a client that `admin-hosts.yaml` does not name. The other
types AWS lists (`WINDOWS`, `ONTAP`, `OPENZFS`) are skipped. The scan is
incomplete when the list has a `NextToken`, a file system is not `AVAILABLE` or
of a type that is not known, a key is given twice, or `RootSquash` names group 0
with another user. A file that is not this output also leaves it incomplete: it
has to be JSON in UTF-8 without a byte order mark, so write it with `>` from a
shell other than Windows PowerShell 5, and without `--query`. A full list with
no Lustre file system gives exit 0. GPW-083 then reads as nothing to check, not
as passed, and says nothing about other regions or accounts.

This was built from AWS's documentation and **has not been run on a real AWS
file system**. Not judged:

- Which user IDs a client sends (GPW-084). AWS documents no setting for it, so
  treat a file system that tenants share as open to each other.
- Security groups. They decide which clients reach the file system, and this
  output does not hold them.
- Encryption. AWS
  [documents it at rest](https://docs.aws.amazon.com/fsx/latest/LustreGuide/encryption-at-rest.html)
  as always on. In transit it
  [depends on the deployment type and the client](https://docs.aws.amazon.com/fsx/latest/LustreGuide/encryption-in-transit-fsxl.html),
  and `SCRATCH_1` is not among the types that offer it. No finding says so.
- Data repository links to S3, backups and who may call the AWS API.

## NVLink partitions

On a rack-scale system such as GB200 or GB300 NVL72, GPUs in one NVLink
partition can reach each other's memory, and GPUs in different partitions can't.
`scan --nvlink-dir` reads saved partitions and checks that no partition holds
GPUs of two tenants. It never contacts a switch.

This was built from NVIDIA's documentation and tried on simulated output only.
No rack-scale system was available. Check the first results against the switch
yourself.

On an NVLink switch of the domain, save the partition list, and then each
partition in it under its ID:

```bash
nv show sdn partition        > partitions.txt
nv show sdn partition 1      > partition-1.txt
nv show sdn partition 32766  > partition-32766.txt
```

Put these files in one folder, one folder per NVLink domain, with a
`tenants.yaml` that says whose each GPU is:

```yaml
tenants:
  team-a:
    - location: "1.1.1"            # every GPU of one compute tray
    - location: "1.2.1.3"          # one GPU
    - location: "1.3.1"          # a tray built with 8 GPUs
      gpus: 8
  team-b:
    - uuid: "12655913173760303306" # one GPU by its UID, as the switch prints it
infrastructure:                    # spares and GPUs that are no tenant's
  - location: "1.18.1"
```

A location is the one in the `GPU Location` column, chassis.slot.host.gpu, or
its first three numbers for a whole compute tray. A tray entry expects 4 GPUs,
as on GB200 NVL72. Set `gpus` on the entry only for a tray built with another
number. The `uuid` is the number in
the `UUID` column. It is not the `GPU-...` UUID of `nvidia-smi`. Host names are
not accepted, because the switch output has none.

```bash
gpuwarden scan --nvlink-dir ./rack1
```

| Rule | Severity | What it reports |
|---|---|---|
| GPW-088 | high | A partition with GPUs of two tenants, the default partition included |
| GPW-089 | medium | Tenant GPUs in the default partition (ID 32766), which is made to hold every GPU and can take in GPUs found later |

To fix GPW-089, delete the default partition and set
`MNNVL_ENABLE_DEFAULT_PARTITION=0`, then save the output again after a restart.
Depending on `FABRIC_MODE_RESTART`, one of the two alone may not be enough
(Table 5 of the partition guide).

A GPU in no partition is not a finding. But when a GPU of a tenant's tray is
out for repair or in no partition, do not lower `gpus`: it says how many GPUs
to expect, not which, so it can hide one that moved into a shared partition.
Replace the tray entry with one entry for each GPU that is in use:

```yaml
tenants:
  team-a:
    - location: "1.1.1.1"
    - location: "1.1.1.2"
    - location: "1.1.1.3"        # 1.1.1.4 is out
```

If the missing GPU turns up in a partition, it is then not in `tenants.yaml` and
the scan is incomplete. Leave a whole idle tray out the same way, until it is
used. Do not move a tenant's missing GPU to `infrastructure`: if it turns up in
another tenant's partition, the scan is clean.

The scan is incomplete (exit 3 without
findings at or above `--fail-on`) when:

- `tenants.yaml` or `partitions.txt` is missing or not understood
- a listed partition has no saved file, or a saved file is not in the list
- the number of GPUs in a list, in `num-gpus` and in the rows don't agree
- the list and a partition file give a partition different names
- a file ends in the middle of a line or holds a line that is not understood,
  such as a hex UUID or a row with another column (the location of such a row is
  still judged)
- a file whose name starts with `partition` is not named as above
- a tenant has no entry
- a tray entry of a tenant has fewer or more GPUs in the saved partitions than
  it expects
- a partition, a GPU, a location or a UUID shows up twice
- a GPU in a partition is not in `tenants.yaml`, or is given to two owners there
- an entry under `tenants` matches no GPU in the saved partitions, which can be
  a partition that was not saved, a wrong entry, or a tenant GPU that is in no
  partition

A tray entry and a GPU entry that give the same GPU to two owners are a
conflict, not an override. When a GPU has two owners, both count, so a finding
can follow from it.

Not covered:

- Whether the saved files are current, and whether they come from the domain
  that `tenants.yaml` describes beyond the checks above.
- The list has no total and no end marker. A list cut at the end of a line is
  noticed only through the partition files and `tenants.yaml`. A lost partition
  that holds only spares, or GPUs nobody listed, is not noticed.
- Two partitions with the same name and size whose files were swapped.
- Other files. Only `tenants.yaml`, `partitions.txt` and `partition-<id>.txt`
  are read, with the ID in decimal. Another name that starts with `partition`
  leaves the scan incomplete. Any other file, such as `3.txt`, is ignored
  without a word.
- The switch's JSON output (`-o json`) and the NMX-Manager REST API. NVIDIA's
  public pages that were read do not show what they return for partitions.
- The NMX-Controller gRPC API, which needs a client program.
- Fabric Manager partitions on HGX systems (`fmpm -l`). That is another model,
  for virtual machines on one baseboard, and is not read yet.
- IMEX domains and the `ComputeDomain` resource of the NVIDIA DRA driver, which
  decide which nodes can share memory on top of the partitions. The other scans
  report [IMEX channel devices](#node-check) but do not judge domains.
- How the switches and their management network are protected. Whoever can
  change partitions can undo them.

The layout is the one of the
[GB200 NVL partition guide](https://docs.nvidia.com/multi-node-nvlink-systems/partition-guide-v1-2.pdf),
section 4.2. Other NVOS releases may print more, and what is not understood
leaves the scan incomplete.

## KVM and Proxmox hosts

`scan --libvirt-dir` and `scan --proxmox-dir` read the saved settings of the
virtual machines of one host and report what weakens the separation between
tenants. They never contact the host.

This was built from the documentation of libvirt, QEMU and Proxmox VE and tried
on made-up files only. It has not run on files saved from a real libvirt or
Proxmox VE host. Check the first results against the host yourself.

On a libvirt host, save the XML of each running VM and the IOMMU group of each
device:

```bash
mkdir host1
virsh -c qemu:///system list --uuid > host1/vms.txt
while read -r vm; do
  [ -n "$vm" ] && virsh -c qemu:///system dumpxml "$vm" > "host1/$vm.xml"
done < host1/vms.txt
for d in /sys/kernel/iommu_groups/*/devices/*; do
  g=${d%/devices/*}
  echo "${d##*/} ${g##*/}"
done > host1/iommu.txt
```

Do not add `--security-info` to `virsh dumpxml`. It writes passwords into the
file.

On a Proxmox VE host, save the configuration of each VM, without the cloud-init
password, and `iommu.txt` as above:

```bash
for f in /etc/pve/qemu-server/*.conf; do
  grep -v '^cipassword:' "$f" > "host1/${f##*/}"
done
qm list | awk 'NR > 1 {print $1}' > host1/vms.txt
```

`vms.txt` is optional and lists the VMs of the host, one UUID or ID per line.
A VM listed there with no file in the folder leaves every rule not judged, and
so does a list that is empty or lacks a VM that has a file. If you save stopped
libvirt VMs too, make the list with `virsh list --all --uuid`.
Without it, a VM whose file was not saved goes unnoticed: the scan only notes
entries of `tenants.yaml` that match no VM.

QEMU options in `args` or `qemu:commandline` can hold secrets too, so keep the
folder private. A finding names an option and never its value.

Add a `tenants.yaml` that says whose each VM is. A libvirt VM is named by its
UUID and a Proxmox VM by its ID. Names are not accepted, because a tenant can
often choose the name of a VM.

```yaml
tenants:
  team-a:
    - uuid: "00000000-0000-4000-8000-000000000001"   # libvirt
  team-b:
    - uuid: "00000000-0000-4000-8000-000000000002"
infrastructure:                                      # VMs that are no tenant's
  - uuid: "00000000-0000-4000-8000-000000000003"
```

For Proxmox the entries are `- id: "101"`. Then scan each folder:

```bash
gpuwarden scan --libvirt-dir ./host1
gpuwarden scan --proxmox-dir ./host2
```

| Rule | Severity | What it reports |
|---|---|---|
| GPW-401 | high | Devices of one IOMMU group set up for VMs of two tenants |
| GPW-402 | high | A tenant VM without SELinux or AppArmor confinement (libvirt only) |
| GPW-403 | high | QEMU runs as root (libvirt only) |
| GPW-404 | critical, high on loopback | A QEMU monitor on TCP or UDP without both TLS and client authorization. A monitor on TCP on a loopback address is rated high, since only the host itself reaches it |
| GPW-405 | high | A tenant VM with a virtio GPU with 3D acceleration |
| GPW-406 | medium | A tenant VM without KVM, or with a machine type that QEMU's security policy does not cover |
| GPW-407 | low to high | QEMU options given past libvirt or Proxmox (`qemu:commandline`, `args`). Medium when they give the VM disks, folders, network or host devices, high when they open the GDB stub over the network |
| GPW-408 | medium | VNC or SPICE on all addresses without a password or TLS |
| GPW-409 | high | A writable disk or shared folder used by VMs of two tenants |

The rules for tenant VMs (GPW-402, 405 and 406) leave out VMs listed under
`infrastructure`. A VM that is in no list is judged like a tenant's, and the
scan is incomplete because nothing says whose disks and devices it shares.

Proxmox VE starts QEMU as root on every VM. The scan says so once for the host
and reports no GPW-403 per VM.

What the scan does not understand is reported as not judged, for the rules it
could matter to, and never as clean. The scan is then incomplete (exit 3
without findings at or above `--fail-on`). Among other things, that happens
when:

- no VM was read, a VM in `vms.txt` has no file, or a file is not a saved VM,
  is too large or is not well formed (XML with a document type declaration is
  refused)
- `tenants.yaml` is missing or not understood, a tenant has no entry, or a VM
  is in no list
- a VM has a PCI device and `iommu.txt` is missing, cut off or does not list it,
  or Proxmox names the device by a resource mapping
- a libvirt VM was not running, so it has no label yet, or its SELinux or
  AppArmor label is missing or is not one sVirt gives (`svirt_...` types,
  `libvirt-` profiles) or a plainly unconfined one
- VNC or SPICE of a libvirt VM listens on all addresses and the XML does not
  show a password, or the XML does not say which address it listens on.
  `virsh dumpxml` leaves passwords out, and TLS for VNC is set in `qemu.conf`,
  so the scan can't tell
- a Proxmox VM sets another `arch` than x86_64 and no `kvm`, since the default
  for `kvm` depends on the host
- `qemu:commandline` or `args` holds an option or value the scan does not know,
  `-readconfig`, `-set`, a disk or device written as JSON, or storage named
  without a path, such as an `rbd:` name or `-blockdev` on a network
- a VM gets a SCSI device of the host, or a disk, folder or host device of a
  kind that is not listed above
- one `rbd` image is named with different server lists
- the `-blockdev` nodes of a VM can't be put together: a node names one that is
  not there, two have one name, or they form a loop

Not covered:

- Whether the saved files are current. Without `vms.txt`, also whether every VM
  of the host was saved.
- VMs that are not running on a libvirt host. A disk or device they are set up
  to use is not compared unless their XML is saved.
- Proxmox templates, which can't be started, and snapshots and pending changes.
- SELinux or AppArmor confinement on Proxmox VE, and whether SELinux is
  enforcing on a libvirt host.
- Mediated devices such as vGPU (`mdev`), USB passthrough, and network
  interfaces that libvirt takes from a pool of virtual functions.
- Shared memory between VMs, and a disk that infrastructure VMs and tenant VMs
  share. Both are noted.
- Paths are compared as written. Two paths to one disk, a Proxmox volume and
  its device node, or the host path behind a `virtiofs` mapping are not matched
  with each other. Disks of VMs on different hosts are not compared.
- A `-blockdev` node that no other node uses counts as writable without
  `read-only=on`. A node used only through `backing=` or by read-only nodes does
  not, so a base image that VMs share is not reported. Writes that a later
  command to QEMU allows, such as a block commit, are not seen.
- ACS on PCI bridges, KSM, the permissions of the libvirt socket and of
  `/dev/vfio`, and the metadata service below the VM.
- What `qm showcmd` prints, and QEMU processes themselves.

The sources are QEMU's
[security chapter](https://www.qemu.org/docs/master/system/security.html),
the libvirt [domain XML format](https://libvirt.org/formatdomain.html) and
[QEMU driver](https://libvirt.org/drvqemu.html), the
[GDB stub](https://www.qemu.org/docs/master/system/gdb.html) page,
[VFIO](https://docs.kernel.org/driver-api/vfio.html) on IOMMU groups and the
Proxmox VE [qm.conf manual](https://pve.proxmox.com/pve-docs/qm.conf.5.html).

## BlueField cards

```
bin/gpuwarden scan --bluefield-dir test/fixtures/bluefield/bad    # saved files, offline
```

A BlueField card can keep tenants apart on the network only if the host it sits
in can't change it. The scan reads the saved output of two NVIDIA tools and
runs nothing. It takes a folder with two files per card, where `<card>` is a
name you pick, such as the server and the device:

| File | Command |
| --- | --- |
| `mlxprivhost-<card>.txt` | `mlxprivhost -d /dev/mst/<device> q --full` on the card's Arm side |
| `mlxconfig-<card>.txt` | `mlxconfig -d /dev/mst/<device> -e q` |

Use `-e`. Without it `mlxconfig` shows only the value for the next boot, not
the mode the card runs in now, and the scan does not judge the card.

| Rule | Severity | What it flags |
| --- | --- | --- |
| GPW-085 | high | a host column is `PRIVILEGED`, one of the three owner settings is `EXT_HOST_PF`, or the card is in separated host mode |
| GPW-086 | high | the card runs in NIC mode, or is set to it from the next boot |
| GPW-087 | high | a `RESTRICTED` host still has RShim (`disable_rshim` is `FALSE`) |

A card gives no finding when every host is `RESTRICTED` with `disable_rshim
TRUE`, `INTERNAL_CPU_OFFLOAD_ENGINE` is `ENABLED(0)` (DPU mode), and
`INTERNAL_CPU_PAGE_SUPPLIER`, `INTERNAL_CPU_ESWITCH_MANAGER` and
`INTERNAL_CPU_IB_VPORT0` are `ECPF(0)`, both now and for the next boot. A card that runs in NIC mode and stays in it is reported by
GPW-086 only.

**Where to collect.** Someone with root on the host can edit anything the host
prints or saves. Run both commands on the card's Arm side, reached over its
management network or BMC, and keep the files away from the tenant's machine.
Output collected on the host of a machine a tenant has had can be forged: a
finding in it is still worth a look, but a quiet result from it proves nothing.
Even then, a quiet result says what the card reported at that moment. It does
not show which rules the card enforces, and it does not check the card's BMC,
its Arm operating system or the switches.

**What is not judged.** The scan is incomplete (exit 3 without findings at or
above `--fail-on`) when one of the two files of a card is missing, can't be
read, is cut, holds an `-E-` line of a tool or a value that is not listed here,
when the `mlxprivhost` file has no `host index` line (the query was not run with
`--full`) or not one level and one of each port function per host, when the
`mlxconfig` file is not the output for exactly one BlueField device, or shows no
current values or not all four settings above,
or when the folder holds a file with another name (files starting with a dot
are skipped). A card with no file at all is not known to the scan, so compare
the count with your inventory.

**Limits.**

- This has not been run against a real BlueField card. The formats come from
  the [mstflint sources](https://github.com/Mellanox/mstflint/tree/master/mlxconfig)
  and NVIDIA's pages on [mlxprivhost](https://docs.nvidia.com/networking/display/mftv4250/mlxprivhost+-+nic+configuration+by+the+host+restriction+tool+(zero+trust+mode))
  and [BlueField modes](https://networking-docs.nvidia.com/bluefieldbmc/26.07/bluefield-modes-of-operation-configuration).
  The sample files in `test/fixtures/bluefield` were written by hand.
- `mlxprivhost` prints `PRIVILEGED` also when its own read of the setting
  fails, so GPW-085 can report a card that is restricted. Check such a card
  with the tool.
- A new restriction can need a reset or power cycle before it applies.
  `disable_rshim TRUE` may show before the RShim is gone.
- The other port functions (`disable_tracer`, `disable_counter_rd`,
  `disable_port_owner`) are not judged.
- Settings made over Redfish or on the BMC are seen only as far as the two
  tools show them.

## Known-vulnerable versions

GPW-056 and GPW-113 compare versions with a list built into the binary,
`pkg/advisory/advisories.yaml`. The scan makes no network call for it.

The list is a snapshot, checked from 2026-12-22 to 2026-12-30. It does not follow new
bulletins, it does not cover every product or every old flaw, and an empty
result does not mean a version is safe.

Where versions come from:

- Container Toolkit and GPU Operator: image tags of workloads in platform
  namespaces, and `spec.toolkit` of the ClusterPolicy.
- GPU driver: the GPU Feature Discovery node labels
  (`nvidia.com/cuda.driver-version.full` and the older ones). Without them,
  `spec.driver.version` of the ClusterPolicy.
- KAI Scheduler: image tags under `kai-scheduler/`, in the `kai-scheduler`
  namespace or a platform namespace.
- YuniKorn, Volcano, Argo Workflows, vLLM, SGLang, Triton and Dynamo: the tag
  of an image from the project's official repository (`vllm/vllm-openai`,
  `lmsysorg/sglang`, `nvidia/tritonserver`, `ai-dynamo/...`, `apache/yunikorn`,
  `volcanosh/vc-...`, `argoproj/workflow-controller` and `argocli`), under any
  registry, in every namespace. Rebuilt or renamed images are not seen.
  A scheduler counts for the whole cluster only in a system namespace or one
  named with `--platform-namespaces`. Anywhere else the finding stays with that
  namespace, so declare the namespace of your own scheduler.
- containerd and CRI-O: `status.nodeInfo.containerRuntimeVersion` of GPU
  nodes. Another runtime, or none, is not judged. containerd before 1.7 is not
  judged either.
- DCGM, DCGM Exporter, Ray, Kubeflow Pipelines, Kubeflow Model Registry,
  KubeVirt and NVSentinel: the tag of an official image, under any registry, in
  every namespace. Ray is reported per namespace. The others count for the
  whole cluster only in a system or platform namespace, like schedulers. For
  DCGM Exporter the tag `<DCGM>-<exporter>` is read as the exporter version.
  A commit in a Ray tag (`2.56.0.9679a5-py313`) is left out.
  Red Hat's builds under other image names are not seen.
- Slurm: `SLURM_VERSION` of `scontrol show config`, which is the controller.
  The versions of the slurmd nodes are not checked.

A version that cannot be read (a digest with no tag, `latest`, a precompiled
driver branch such as `580`, a toolkit installed on the host) is listed under
"Versions not judged" and in `notes` of the JSON report. So is a release branch
that the newest bulletins do not mention, such as driver R535 or R570 and Slurm
24.11 at their last fixed release. None of these is a finding, and none makes
the scan incomplete.

A distribution can add a fix to its own containerd or CRI-O build and keep the
old number. Ubuntu's packaging reports the bare upstream version, for example
`2.2.1`, with security patches added on top. So an affected number is listed as
not judged, with "may be fixed by your distribution" and the CVE ids, when:

- it carries a packaging mark (`ubuntu`, `+deb`, `~ds`, `rhaos`, `.el9`,
  `amzn` or a package revision such as `-1`), or
- it is a bare containerd number on a node whose `osImage` is Ubuntu, Debian,
  Amazon Linux, Azure Linux, Container-Optimized OS, Bottlerocket or SUSE.
  That includes nodes there that run the upstream project's or Docker's
  packages, which cannot be told apart. Check the package changelog. On SUSE a
  version with `v` is listed this way too, because SUSE's package writes it.

Elsewhere a version that starts with `v` is judged, and so is a k3s or RKE2
build (`-k3s1`) on any system.
Other vendor builds that keep the bare number are judged as upstream and can be
reported although they are patched.

Some limits worth knowing. For other components, a version number cannot show a
fix that was backported. Some flaws only apply in one configuration (CDI mode,
say), and the finding says so instead of checking it. Driver entries follow the
Linux Tesla rows of NVIDIA's bulletins, and the vGPU Manager entries the Linux
KVM rows (see [vGPU Manager](#vgpu-manager)).
The vLLM and Argo Workflows entries are a selection: both projects have
published more advisories than are listed, and serious ones may be missing.
containerd, CRI-O, Ray, Kubeflow and KubeVirt are selections too. runc, crun,
CRIU, MUNGE, Apptainer and jupyter-server are not in the list, because the scan
does not see their version. Ollama is not in the list.

### vGPU Manager

A host with the NVIDIA vGPU Manager is compared with NVIDIA's vGPU Manager rows,
which have other numbers than the ordinary driver. The scan knows such a host by
the GPU Operator's manager pods, and the host below a vGPU machine by a node
label. A manager installed by hand is listed as not judged only when its node is
labeled for vGPU. Without such a label the scan can't see it and says nothing
about it. Run `node-check` on the node in both cases. XenServer, VMware and
Windows hosts are not recognized by `node-check`.

In a scan the version comes from:

- the image tag of the GPU Operator's manager pods and DaemonSet in platform
  namespaces. A DaemonSet that is scheduled nowhere is left out. Without any of
  them in a proven platform namespace (see below), also `spec.vgpuManager` of
  the ClusterPolicy, when it and `spec.sandboxWorkloads` are both enabled. A
  digest, a tag that is not a driver version, and the tag 580.178.04, which is a
  guest driver's number, are not judged.
- the node label `nvidia.com/vgpu.host-driver-version`, which GPU Feature
  Discovery writes inside a vGPU machine. It is the manager of the host below,
  so whoever runs that host has to upgrade it. A Windows number such as 582.51
  is not judged.

A node that runs a manager pod is not compared with the ordinary driver list,
and a note names it. That needs proof that the pod's namespace is the
platform's: it is named with `--platform-namespaces`, it is one by its name
alone (`kube-*`, and `openshift-*` on OpenShift), or a ClusterPolicy read from
the cluster names it in its status. A scan of files does not take a
ClusterPolicy's word for it. Without proof the driver finding stays and says
that the node has such a pod.
The labels `nvidia.com/gpu.workload.config=vm-vgpu` and
`nvidia.com/gpu.deploy.vgpu-manager=true` only say what a node is meant for.
They add a note or a sentence and never remove a finding. A node with such a
label gets the note unless a manager pod in a proven namespace is on it, so a
scan without pods notes every labeled node.

Whoever is root on a node can change its labels, so where tenants are root they
can hide or change what a label says about their own node.

A scan of files takes a manager pod's phase, and a DaemonSet's count of
scheduled pods, as the file gives them. A pod marked `Succeeded` or `Failed`, or
a count of 0, leaves that object out.

In `node-check` the check `vgpu-manager` takes the host to run the manager when
the module `nvidia_vgpu_vfio` is loaded, or when the `nvidia` driver holds an
SR-IOV virtual function of an NVIDIA device. The version is the one of the loaded
module, `/sys/module/nvidia/version`. It is `not_applicable`, never OK, for a
release branch that the newest bulletins do not mention.

Releases without a manager row in the newest bulletins are not judged: 535, 550
and 570 at their last fix, and every 590 release, for which bulletin 5747 has
only a Cloud Gaming manager row. This check has not been tried on a real vGPU
host.

To update the list:

1. Open the vendor's own advisory (for NVIDIA,
   [product-security](https://github.com/NVIDIA/product-security); for Slurm,
   the SchedMD announcement and the CHANGELOG of each branch; for schedulers
   and inference servers, the project's security advisories).
2. Add one entry per component and fixed version, with the CVE ids, the
   source's wording of the affected range, the URL and the date you checked it.
   A `condition` starts with the id it limits.
   Add the branch for drivers and Slurm, and update `branches.current`. For
   the others, add `from` when the source names an oldest affected version.
3. Add the new boundaries to `pkg/advisory/advisory_test.go` and run
   `go test ./pkg/advisory/`. The loader rejects unknown fields and incomplete
   entries.

## Node check

`gpuwarden node-check` looks at the node it runs on and prints one line. It is
made for the health check slots that cluster tools already have: Slurm hooks,
LBNL Node Health Check (NHC), Kubernetes Node Problem Detector (NPD) and
anything that reads Nagios plugin codes. How to wire each one is in
[INTEGRATIONS.md](INTEGRATIONS.md#node-check).

```bash
sudo gpuwarden node-check
# GPUWARDEN CRITICAL - bmc-device: /dev/ipmi0 (mode 0666) is open to every user: any tenant can talk to the BMC
```

It reads local files under `/proc`, `/sys`, `/dev`, the Slurm, containerd and
Kata configuration folders, and saved files you name with
`--conf-compute-file` and `--gpu-memory-file`. It
opens no network connection, runs no command and reads no process
environment. It never drains, kills, resets or deletes anything. Run it as
root, because another user's open files can't be read otherwise.

### Checks

| Check | Reports | State | Why it matters |
|---|---|---|---|
| `gpu-fencing` | On a Slurm node with GPUs, `ConstrainDevices` is not `yes` or `TaskPlugin` has no `task/cgroup` | CRITICAL | A job can open GPUs it was not given |
| `bmc-device` | An IPMI device file every user can read or write | CRITICAL | A tenant can talk to the BMC |
| `dpu-device` | An RShim device file every user can read or write | CRITICAL | A tenant can reflash or take over the BlueField DPU |
| `ib-management-device` | `/dev/infiniband/umad*` or `issm*` open to every user | CRITICAL | With `umad` a tenant can send fabric management datagrams; opening `issm` marks the port as running a subnet manager |
| `imex-channel` | An IMEX channel open to every user | WARNING | Jobs that share a channel can share GPU memory across nodes |
| `checkpoint-restore` | containerd configured with `enable_experimental_restore_via_create = true`. Never OK, see below | WARNING | Whoever can create pods can skip the pod's security settings with a checkpoint image |
| `driver-params` | NVIDIA driver with profiling open to all users, or with system memory clearing turned off | WARNING | Performance counters leak what others run; memory may keep old data |
| `monitoring-ports` | Port 9400 (DCGM exporter), 5555 (DCGM host engine) or 1778 (dynolog) listening on every address | WARNING | These are not known to ask for a login unless one is set up |
| `leftover-processes` | Processes of users with no job on the node, or a cgroup of an ended job that still has processes | WARNING | Left over from a job, or started outside the scheduler |
| `leftover-gpu` | Such a process holds an NVIDIA device | CRITICAL | The next tenant shares the GPU with it |
| `leftover-shm` | POSIX or System V shared memory of users with no job | WARNING | Data a later process may read |
| `gpu-memory` | From `--gpu-memory-file`: ECC off or about to change, row remapping failed or waiting, page retirement waiting, new uncorrectable errors | WARNING | See [GPU memory](#gpu-memory) |
| `gpu-iommu` | An NVIDIA GPU bound to VFIO with no IOMMU group, or two of them in one group. With `--gpu-memory-file`, also the other GPUs: no group, or IOMMU pass-through | WARNING | The IOMMU does not limit what the GPU can reach, or does not keep the two GPUs apart |
| `vgpu-manager` | A host that runs an NVIDIA vGPU Manager with a published flaw, see [vGPU Manager](#vgpu-manager). Not tried on a real vGPU host | WARNING | A guest of one tenant may reach the host or other guests |
| `kvm-acs` | ACS off on a PCIe port above a GPU bound to VFIO, or a switch port without ACS there and a device beside it in another IOMMU group | WARNING | Devices can reach each other without the IOMMU |
| `kvm-gpu-reset` | A GPU bound to VFIO that Linux can't reset on its own | WARNING | State may carry over to the next virtual machine |
| `kvm-cpu-mitigations` | On a VM host, a CPU flaw that a guest can use and that the kernel reports as not mitigated | WARNING | A virtual machine may read or affect the host or another machine |
| `kvm-vfio-params` | On a VM host, `allow_unsafe_interrupts`, `enable_unsafe_noiommu_mode` or `disable_denylist` is on | WARNING | Each one takes away a protection of VFIO |
| `kvm-ksm` | On a VM host, kernel samepage merging on, or merged pages left | WARNING | One machine can learn about or change the memory of another |
| `kvm-libvirt-socket` | libvirt's socket open to every user with authentication off, or its TCP port without TLS with no authentication (CRITICAL), or with SASL that is not limited to GSSAPI (WARNING) | CRITICAL or WARNING | Whoever reaches libvirt has root |
| `kvm-vfio-device` | A VFIO group or device file open to every user | CRITICAL | Any user can take over the device |

`checkpoint-restore` reads `/etc/containerd/config.toml`, the files under
`/var/lib/rancher/k3s` and `/var/lib/rancher/rke2` of the same name, and what
they import. containerd added the setting in 2.2.7 and 2.3.4, turned it off by
default
([advisory](https://github.com/containerd/containerd/security/advisories/GHSA-p7v4-vr35-mj6f))
and removed the feature in 2.4.0. containerd 2.1.0 to 2.2.6 and 2.3.0 to 2.3.3
restore checkpoint images through `CreateContainer` whatever the file says, and
node-check doesn't know the version. So the check is `not_applicable`, never OK,
when the setting is off or absent; GPW-056 judges the version. Files are applied
in the order containerd imports them. In a `version = 3` file the older
`io.containerd.grpc.v1.cri` table can turn the setting on but not off, since 2.2
ignores it and 2.3 reads it. A configuration passed with `--config` from
another place is not seen. CRI-O's own setting is not read.

A job counts as running only while a `slurmstepd` owned by root is in the
place Slurm gives it: the `job_N/step_X/slurm` cgroup with cgroup v2, or the
job's own freezer cgroup with v1. A root process that a tenant managed to name
`slurmstepd` does not count. A process left in the cgroup of a job that is gone
is a leftover, and a process inside the cgroup of a running job never is,
whatever user it runs as.

Other `slurmd` and `slurmstepd` processes are only believed when their program
has that name and they are in the pid namespace of process 1, so one in a pod
with its own is ignored, and so is one whose cgroup is a container's
(`kubepods`, Docker, containerd, CRI-O, Podman, LXC). Zombies are ignored too.
The mount namespace is not
compared, because a `slurmstepd` can be in that of its job. While a
`slurmstepd` of the node is outside its place, as happens for a moment when a
job starts or ends, processes that could belong to a job are UNKNOWN. The
`slurmstepd infinity` that only keeps the cgroup scope is not counted. It is
told apart by its command line, which is read for root's `slurmstepd` and
nothing else.

A process that keeps forking may never show up in the list of processes. Inside
a job's cgroup it is still noticed, because `leftover-processes` also reports an
ended job whose cgroup has processes (`cgroup.events` with cgroup v2,
`cgroup.procs` with v1). The job whose Epilog runs is left out of this while its
`slurmstepd` is there. An ended job is only reported when it is seen in two
looks at the node.

`leftover-gpu` looks at the open files of each such process and of all its
threads, and at its memory mappings, because a mapped device stays in use after
the file is closed. A mapping counts by its path or by the device node behind
it. When the main thread has ended, another thread's mappings are read. It reads
at most 4096 files per table, 65536 files and 512 threads per process, and
131072 lines of mappings. Past that, when the time runs out first, when a thread
ends while it is read, or when no mappings can be read, it reports UNKNOWN.
A file that is closed or moved while it is looked at makes it look once more.
The rest of the process is still read, and UNKNOWN is only reported when no
device is found in it. What it found is still reported. A process that moves an open
device to another number after the list of numbers was read, and closes the old
one before anything looked at it, can still be missed. A mapping stays put.

The three `leftover` checks and `gpu-fencing` only apply where `slurmd`,
`slurmstepd`, a Slurm job cgroup or the `slurmstepd.scope` cgroup is found. Users below ID 1000 (`--min-uid`),
`nobody` and systemd dynamic users are treated as system accounts. Name
administrators and site services with `--allow-uid`.

The severity of the device checks rests on what the device does, not on how it
is shipped. The Linux kernel asks for no capability to use an IPMI or `umad`
device, so the file mode is what keeps a tenant out, and RShim's documentation
shows that writing to its files loads DPU firmware and resets the DPU. We have
not confirmed the mode the RShim driver gives its devices, or that the DCGM
host engine asks for no login. The host engine listens only on 127.0.0.1 unless
told otherwise; dynolog listens on every address.

Some things are left out on purpose because a healthy node has them: GPU and
`uverbs` device files with mode 0666 (NVIDIA's and RDMA's defaults, fencing is
done with device cgroups) and ports bound to loopback.

### GPU memory

Published Rowhammer attacks flip bits in the memory of some NVIDIA GPUs
([GPUHammer](https://gpuhammer.com), 2025, and
[GPUThor](https://gputhor.com), 2026), so a tenant that runs code on a GPU may
change data it was never given. ECC is what NVIDIA GPUs have against bit flips.
**It does not stop such attacks:** the authors of GPUThor report getting past it
on RTX A4000, A4500, A5000 and A6000 cards. An OK here means that ECC is on and
no repair is waiting. It does not mean the GPU is safe from Rowhammer.

`node-check` runs no commands, so save the output of this query and name the
file. A systemd timer or cron job can do that once a day and after each boot:

```bash
(umask 022; timeout 60 nvidia-smi --query-gpu=index,ecc.mode.current,ecc.mode.pending,ecc.errors.uncorrected.volatile.total,ecc.errors.uncorrected.aggregate.total,remapped_rows.pending,remapped_rows.failure,retired_pages.pending --format=csv > /run/gpuwarden-gpu-memory.csv)
sudo gpuwarden node-check --gpu-memory-file /run/gpuwarden-gpu-memory.csv
```

Without `--gpu-memory-file`, `gpu-memory` is `not_applicable`, and `gpu-iommu`
judges only the GPUs that are bound to VFIO. The column names are those of
`nvidia-smi --help-query-gpu`
([nvidia-smi documentation](https://docs.nvidia.com/deploy/nvidia-smi/index.html)).
Keep the header line. More columns are fine. No serial number or UUID is needed.

What `gpu-memory` says for each GPU:

- **ECC off** on a model that has it is a WARNING. So is a mode that will change
  at the next reboot, in either direction. Turn ECC on with `nvidia-smi -e 1`
  and reboot. It costs some memory and some speed.
- **No ECC on the model** (`[N/A]`) makes the check `not_applicable`, and the
  message says that this is not a clean result.
- **Row remapping failed**, **row remapping waiting for a GPU reset** and
  **page retirement waiting for a reboot** are each a WARNING of their own.
  NVIDIA describes the repair steps in its
  [memory error management guide](https://docs.nvidia.com/deploy/a100-gpu-mem-error-mgmt/index.html).
- **Uncorrectable errors since the driver was loaded** are a WARNING. Errors
  from earlier in the life of the GPU are only named in the message. Without
  persistence mode the driver can unload between jobs, which starts this count
  again.
- A value that can't be read and a line that is cut off are **not judged**:
  UNKNOWN, unless something else already is a WARNING.
- With ECC on, the repairs have to be readable: both `remapped_rows` columns,
  or `retired_pages.pending` where neither is there. Otherwise they are not
  judged.
- The file has to list the GPUs the node shows: its NVIDIA GPUs on the PCI bus
  that are not bound to VFIO, or its device files where the bus can't be seen,
  as in some containers. Fewer lines, more lines or a GPU index the node does
  not have are not judged. **A file from another node with as many GPUs can't
  be told apart.**
- With every GPU bound to VFIO, or with no GPU to be seen, as under WSL, the
  check is `not_applicable` and the message says why.

NVIDIA's flag for too many SRAM errors
(`ecc.errors.uncorrected.aggregate.sram.thresholdExceeded`) is not judged, and
neither are the other SRAM, corrected or per unit counters.

The file is trusted on the same terms as the one for `--conf-compute-file`: it
has to belong to root, a system account or the user who runs the check, nobody
else may be able to write it or a folder on the way, and it has to be written
since the node last started and at most 24 hours ago. An older one can still
raise a WARNING but is never OK. The path is used as given, not below `--root`.

`gpu-iommu` reads the IOMMU group and the driver of every NVIDIA GPU under
`/sys`
([how the kernel shows groups](https://docs.kernel.org/driver-api/vfio.html)).

A GPU bound to `vfio-pci`, or a variant of it, is passed to a virtual machine.
`nvidia-smi` on the host can't see it, so these GPUs are judged without any
file:

- No IOMMU group, or the `vfio-noiommu` group, is a WARNING.
- Two of them in one group is a WARNING. The IOMMU does not separate devices
  that share a group. **This is fine when both go to the same virtual
  machine.** `node-check` can't see virtual machines or tenants, so it can't
  tell. Use `--skip gpu-iommu` once you have checked it.
- The audio and USB functions of a GPU and PCI bridges in its group are normal
  and do not count. Each virtual function counts as a GPU of its own.
- Only NVIDIA display controllers that are bound to VFIO count as passed on. An
  NVSwitch or another vendor's device in the same group is not reported.

The other GPUs are judged only with `--gpu-memory-file`. No group, or
`vfio-noiommu`, means the IOMMU is off for that GPU. A group type of `identity`
is pass-through, as `iommu=pt` on the kernel command line gives it
([kernel documentation](https://github.com/torvalds/linux/blob/v6.12/Documentation/ABI/testing/sysfs-kernel-iommu_groups)).
Both are a WARNING. Many GPU hosts run with `iommu=pt` for speed, so expect this
warning there. Use `--skip gpu-iommu` if you have decided to keep it.

An OK says when a GPU shares its group with another GPU that is not passed on.
A PCI device that is removed while the check reads it is left out.

vGPU is not judged. A GPU shared through mdev, or through virtual functions that
stay on the nvidia driver, is not seen as passed on, and without
`--gpu-memory-file` the check answers that no NVIDIA GPU is bound to VFIO.

A device under `/sys` whose driver, class or group can't be read is UNKNOWN,
unless something else already is a WARNING. In an x86 virtual machine the check
is `not_applicable`: the IOMMU that counts is the host's. Arm virtual machines
are not told apart, so one without a virtual IOMMU gets the warning.

The check of passthrough GPUs was tried on made-up `/sys` trees only, on no host
that passes a GPU to a virtual machine.

Tested on two real cards. An RTX A6000 (driver 620.70.10) had ECC off and its
host was in IOMMU pass-through, and both were reported. An A100 SXM4 80 GB in a
virtual machine had ECC on and no repair waiting. The IOMMU was not judged
there.

Not tested: no card with a row remap waiting or failed has been seen. Output
with MIG on, from cards without ECC and with errors or repairs has been made up
after the real format and NVIDIA's documentation, and so have the test files for
the A100.

### KVM hosts

The `kvm-` checks look at a host that runs virtual machines, or that sets GPUs
aside for them.

A node counts as such a host when KVM is in use or when an NVIDIA GPU is bound
to `vfio-pci` or a variant of it. The name of a program alone never counts.
Elsewhere `kvm-cpu-mitigations`, `kvm-vfio-params` and `kvm-ksm` are
`not_applicable`, so ordinary GPU, Kubernetes and Slurm nodes don't change.

Whether KVM is in use is read from `/sys/module/kvm_intel/refcnt` or
`kvm_amd/refcnt`, which every user can read, so a run without root gives the
same answer. The kernel counts a reference for every open `/dev/kvm`, virtual
machine and virtual CPU
([`kvm_init`](https://github.com/torvalds/linux/blob/v6.18/virt/kvm/kvm_main.c)).
A paused machine counts, and so does a program that only holds `/dev/kvm` open,
with no machine. A count of 0 means that no virtual machine runs.

KVM that is built into the kernel, as on arm64, has no count. There `node-check`
looks for a process with an open file that points to `anon_inode:kvm-vm`. It
needs root for the processes of other users: where the files of a process named
like a hypervisor (`qemu-system-*`, `qemu-kvm`, `kvm`, `cloud-hypervisor`,
`firecracker`, `crosvm`) can't be read, or the time runs out before every
process was looked at, the three checks are UNKNOWN. A host whose machines are
all stopped and that has no GPU on VFIO is not judged.

`node-check` can't see which tenant owns a virtual machine. Each message says
what that leaves open.

- **`kvm-acs`** reads the PCIe configuration space of every root port and
  switch downstream port above a GPU bound to VFIO. Linux asks for source
  validation, request and completion redirect and upstream forwarding before it
  gives a device an IOMMU group of its own
  ([`REQ_ACS_FLAGS`](https://github.com/torvalds/linux/blob/v6.18/drivers/iommu/iommu.c)).
  It makes the groups when it finds the devices, so ACS turned off later, with
  `setpci` for example, leaves the groups and `gpu-iommu` as they were. We saw
  this in a virtual machine with an emulated IOMMU and PCIe switch.
  [NVIDIA's NCCL guide](https://docs.nvidia.com/deeplearning/nccl/user-guide/docs/troubleshooting/gpu_troubleshooting.html)
  tells bare metal users to turn ACS off for speed, which does not suit a host
  that passes GPUs to virtual machines of different tenants. A port whose
  configuration can't be read is UNKNOWN. A switch downstream port with no ACS
  at all is a WARNING when a device below another port of the same switch is in
  another IOMMU group than the GPU: Linux
  [gives each such port a group of its own](https://github.com/torvalds/linux/blob/v6.18/drivers/iommu/iommu.c),
  although nothing on the switch keeps their devices apart, so `gpu-iommu` says
  nothing. Where the devices beside the port share the GPU's group, the message
  says so and `gpu-iommu` judges the group. If the switch or a group can't be
  read, the check is UNKNOWN. A root port without ACS is named in the message
  and not judged. Only the ports above the GPU are looked at. A port beside
  them, with ACS off or missing, may let its own device reach the GPU, and that
  is not seen. The full configuration space needs root. Without it,
  on a node with a GPU bound to VFIO, the check is UNKNOWN and says "not judged,
  needs root". Without such a GPU it is `not_applicable`.
- **`kvm-gpu-reset`** reads `reset_method` of each GPU bound to VFIO
  ([kernel documentation](https://github.com/torvalds/linux/blob/v6.18/Documentation/ABI/testing/sysfs-bus-pci)).
  An empty file, or none together with no `reset` file, means Linux has no way
  to reset that function by itself. VFIO may still reset the whole bus, which is
  not checked. **An OK does not show that GPU memory is cleared** between two
  machines.
- **`kvm-cpu-mitigations`** reads
  `/sys/devices/system/cpu/vulnerabilities/`. It only judges the flaws the
  kernel marks as
  [guest-to-host or guest-to-guest](https://docs.kernel.org/admin-guide/hw-vuln/attack_vector_controls.html):
  `gather_data_sampling`, `indirect_target_selection`, `l1tf`, `mds`,
  `mmio_stale_data`, `reg_file_data_sampling`, `retbleed`,
  `spec_rstack_overflow`, `spectre_v2`, `srbds`, `tsa`, `tsx_async_abort` and
  `vmscape`, and `itlb_multihit`, which lets a guest
  [stop the machine](https://docs.kernel.org/admin-guide/hw-vuln/multihit.html).
  `spectre_v1`, `spec_store_bypass` and `meltdown` also can read "Vulnerable"
  and are not about guests. A flaw is open when any part of its text says
  "Vulnerable" or leaves guests uncovered, such as `IBPB: disabled`, TSA's
  `user/kernel boundary` or arm64's `but not BHB`. SRSO with `no microcode`, or
  with microcode alone, is open too. A text that `node-check` does not know
  makes the check UNKNOWN unless another flaw is open. A text in which the
  kernel itself says "Unknown", as in a virtual machine that cannot tell what
  its own host does, is named in the message as not judged and does not change
  the result. Vendor kernels may have texts of their own. SMT and STIBP parts
  are about two threads of one core and are not judged, and neither are firmware
  and microcode versions. A file the kernel does not have is named and not
  judged. Many HPC sites boot with `mitigations=off` for speed, which is a fair
  choice on a host with one tenant: use `--skip kvm-cpu-mitigations` there.
- **`kvm-vfio-params`** reads the parameters of the loaded VFIO modules under
  `/sys/module`
  ([interrupts](https://github.com/torvalds/linux/blob/v6.18/drivers/vfio/vfio_iommu_type1.c),
  [no IOMMU](https://github.com/torvalds/linux/blob/v6.18/drivers/vfio/vfio_main.c),
  [denylist](https://github.com/torvalds/linux/blob/v6.18/drivers/vfio/pci/vfio_pci.c)).
- **`kvm-ksm`** reads `/sys/kernel/mm/ksm/`
  ([documentation](https://docs.kernel.org/admin-guide/mm/ksm.html)). Shared
  pages have been used across virtual machines to change the memory of another
  one ([Flip Feng Shui](https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/razavi)).
  It can't see which machines allow merging (libvirt's `nosharepages` turns it
  off) or whether they belong to one tenant. Some distributions turn KSM on when
  QEMU is installed.
- **`kvm-libvirt-socket`** looks at `libvirt-sock` and `virtqemud-sock` under
  `/run/libvirt`, at `/etc/libvirt`, and at TCP port 16509, where only a
  listener of root counts. Where `virtqemud-sock` is there, `virtproxyd.conf`
  alone speaks for `libvirt-sock` and the port. A socket that every
  user can open is how libvirt ships where polkit decides
  ([libvirt authentication](https://libvirt.org/auth.html)), so it is a finding
  only when `auth_unix_rw` is `"none"`. On the TCP port, which has no TLS,
  `auth_tcp = "none"` is CRITICAL. With SASL, which is the default, it is a
  WARNING unless `/etc/sasl2/libvirt.conf` limits `mech_list` to `gssapi`
  ([daemons](https://libvirt.org/daemons.html)). Polkit rules, the members of
  the `libvirt` group, the TLS port and command line options of the daemon are
  not read.
- **`kvm-vfio-device`** looks at `/dev/vfio/<group>`, `/dev/vfio/noiommu-<n>`
  and `/dev/vfio/devices/vfio<n>`
  ([VFIO](https://docs.kernel.org/driver-api/vfio.html)). `/dev/vfio/vfio` with
  mode 0666 is normal and not reported. It looks on every node, because these
  files only exist where a device is bound to VFIO.

`kvm-acs` and `kvm-gpu-reset` are `not_applicable` inside an x86 virtual
machine, where the PCI bus is what the host shows.

Tried in a virtual machine with an emulated IOMMU and PCIe switch, with good and
bad states, where two network cards stood in for the GPUs, and read only on
real Linux servers, one of which runs virtual machines. No host that passes a
GPU to a virtual machine was tried.

### Confidential computing checks

The `cc-` checks look at the setup for AMD SEV-SNP, Intel TDX and the NVIDIA GPU
confidential computing mode.

**They are no proof.** Every one of them shows what the node reports about
itself, or what its files say. Root on the node can fake all of it, and a tenant
who doesn't trust the operator learns nothing from an OK. Only a report signed
by the hardware, checked against the vendor's certificates with a fresh nonce,
could show more, and `node-check` doesn't do that. An OK doesn't mean that any
memory, disk or link is protected.

On a node that reports no SEV-SNP or TDX, all of them are `not_applicable` and
the node's state and exit code stay as they were. A node **claims** more than
that when a Kata configuration in use has `confidential_guest = true`. Then:

- `cc-cpu-host` gives a WARNING on a host with SEV or SEV-ES but no SEV-SNP.
  Without a claim it is `not_applicable`, and its message still says what the
  node reports: KVM turns SEV and SEV-ES on by itself on many AMD servers.
- `cc-iommu-mode` looks at the IOMMU settings of an AMD host that could run SEV
  guests, even with SEV-SNP off, since they can be the reason.

`cc-gpu-state` judges a file whenever you give it one.

"In use" leaves out what the release only ships: a `configuration-*.toml` file
in one of the two `share/defaults/kata-containers` folders, or in its
`runtime-rs` folder. `configuration.toml`, links into `runtimes/`, and files
under `runtimes/`, `custom-runtimes/` or `/etc` are in use. If you point
containerd at a shipped file by its own name, node-check does not count it, and
with `--expect-confidential` that is CRITICAL.

A Kata file that can't be read or trusted is UNKNOWN on a node with SEV-SNP or
TDX, or when expected. Elsewhere it claims nothing, and the message of the
`not_applicable` result names it.

kata-deploy's TEE profile (`try-kata-tee.values.yaml`) sets up the SNP and TDX
runtimes on every node it selects, so plain nodes in that cluster get the
claim warnings. It also installs `coco-dev`, which needs no TEE, so
`cc-kata-config` always warns on the confidential nodes.

With `--expect-confidential` you say that the node should have such a setup,
either as a host or as a guest. A missing part is then CRITICAL.

| Check | Reads | Reports |
|---|---|---|
| `cc-cpu-host` | `kvm_amd` and `kvm_intel` module parameters | OK with SEV-SNP or TDX on. With only SEV or SEV-ES, WARNING when claimed and CRITICAL when expected. CRITICAL when expected and all are off |
| `cc-cpu-guest` | `/proc/cpuinfo`, `/sys/devices/system/cpu/sev`, `/dev/sev-guest`, `/dev/tdx_guest` | OK in an SEV-SNP or TDX guest. CRITICAL when expected and a virtual machine is neither |
| `cc-host-memory` | the `sme` and `tme` CPU flags, `mem_encrypt=` on the command line | Whether the `sme` or `tme` CPU flag is reported, which is not proof that it is in use. WARNING when `mem_encrypt=on` gave no SME, or an expected AMD node has none. Never CRITICAL: it only helps against somebody who takes the memory modules out |
| `cc-iommu-mode` | `/proc/cmdline` on AMD hosts | With SEV-SNP on, claimed or expected: WARNING when the IOMMU is off, or with SEV-SNP off and in passthrough or set to `amd_iommu=pgtbl_v2` (kernels from 6.11 do not start SEV-SNP with either on some CPUs) |
| `cc-kata-config` | `/etc/kata-containers`, `/opt/kata/share/defaults/kata-containers` and `/usr/share/defaults/kata-containers`, with their `config.d` drop-ins | For files in use with `confidential_guest = true`: CRITICAL for `enable_debug`, `debug_console_enabled`, `agent.debug_console` in `kernel_params`, a `guest_hook_path`, or a `shared_fs` other than `none`. WARNING when `enable_annotations` lets a pod choose the kernel, image, initrd, firmware or hooks, or when a `coco-dev` configuration is set up next to them. CRITICAL when expected and Kata files are there but none in use has `confidential_guest = true` |
| `cc-gpu-binding` | `/sys/bus/pci/devices` on a host with such Kata files | WARNING when some NVIDIA GPUs are bound to `vfio-pci` and others to a host driver |
| `cc-gpu-state` | the file given with `--conf-compute-file` | CRITICAL with DevTools mode on. WARNING with the CC state off (CRITICAL when expected) or not ready, with Protected PCIe mode judged on ready and DevTools. UNKNOWN for an expected guest with an NVIDIA GPU on the PCI bus and no `/dev/nvidia` device. OK with it on, ready and DevTools off |
| `cc-swap` | `/proc/swaps`, `/sys/class/block` | WARNING for swap on a device that is not a dm-crypt mapping. zram stays in memory unless its `backing_dev` names such a device. Swap on a file or on a LUKS2 OPAL mapping is UNKNOWN |
| `cc-disk` | `/proc/1/mountinfo`, `/sys/class/block`, and on Slurm `TmpFS` and `BasePath` | Whether `/`, the kubelet and container runtime folders and the job scratch folders are on dm-crypt mappings. A plain disk is only a WARNING when expected. UNKNOWN when `slurm.conf` or a scratch folder can't be told, as with `Include` lines |

`node-check` runs no commands, so the GPU mode comes from a file that you save
in the guest, where `nvidia-smi` sees it:

```bash
(umask 022; { nvidia-smi conf-compute -q; nvidia-smi conf-compute -d; } > /run/gpuwarden-conf-compute.txt)
sudo gpuwarden node-check --expect-confidential --conf-compute-file /run/gpuwarden-conf-compute.txt
```

Kata files are only read when root alone can change them: the file, its
`config.d` folder, every folder and link on the way belongs to root, and none
is writable by everybody or by a group other than root's. Anything else is
UNKNOWN. The saved `nvidia-smi` file may also belong to a system account or to
the user running the check, with the same rule on who may write it.
That holds for the folders and links on the way to it as well, so save it where
only you and root can write.

Kata Containers reads every file in `config.d`, whatever its name. Outside
those folders node-check reads only `.toml` files, so a configuration that the
runtime is pointed at under another name is not judged.

Protected PCIe mode reports `CC State: OFF`. It is judged as a mode of its own,
on the ready state and DevTools. NVIDIA's example of it shows
the GPUs as `Not Ready`; that the line reads `Ready` once the mode is set up is
not confirmed.

One more limit: a mount made later over a parent folder hides the mounts below
it, and node-check does not see that.

The second command matters: `-q` doesn't show the DevTools mode, and without it
the result is never OK. The file has to be at most 24 hours old and written
since the node last started, which needs `btime` in `/proc/stat`. An older one can still raise a WARNING or CRITICAL
but is never OK. It also has to belong to root, a system account or the user who
runs the check, and must not be writable by everybody. The path is used as given,
not below `--root`.

What these checks can't see:

- Firmware and microcode versions, and whether any of it works. Nothing is
  attested.
- An SEV or SEV-ES guest without SEV-SNP, or a guest behind a paravisor that
  has no `/dev/sev-guest`, is not recognized as a guest.
- Kata files that containerd or CRI-O point to outside the three folders, and
  what pod annotations change.
- A GPU without the CC mode: we haven't confirmed what `nvidia-smi` prints
  there, so such output is UNKNOWN.
- Where a dm-crypt mapping keeps its key, or which cipher it uses. Self-encrypting
  drives and encryption below a network or storage service don't show. Disks
  below network filesystems, overlay, ZFS and Btrfs are not judged.

### States and exit codes

| State | Meaning | Exit code |
|---|---|---|
| OK | Nothing found | 0 |
| WARNING | A weak setting or a leftover | 1 |
| CRITICAL | A tenant boundary is open | 2 |
| UNKNOWN | Something needed could not be read, or the time ran out | 3 |

A check that does not apply to the node is `not_applicable`. The overall state
is the worst one, with UNKNOWN above OK and below WARNING. A usage error is
also 3. An input that is there but can't be read is never OK. A missing one can
mean that the thing is not there: a kernel without System V IPC has no
`/proc/sysvipc/shm`, and a node without IPv6 has no `/proc/net/tcp6`. In a
container without the node's IPC namespace (`hostIPC`), that file lists the
container's own segments, so `leftover-shm` is UNKNOWN there unless it finds
something.

`--format npd` and `--format nhc` use what those tools understand, which has no
warning level. `--fail-on` picks what counts as a problem there: `critical`
(default), `warning`, `unknown` or `never`.

Don't use `--fail-on unknown` or `--fail-on warning` where a failure drains or
cordons the node. A tenant can make a result UNKNOWN on purpose, for example
with very many processes, or WARNING, by listening on port 9400, and would take
the node out for everybody.

| Format | 0 | 1 | 3 |
|---|---|---|---|
| `npd` | Healthy | A check at or above `--fail-on` | Otherwise, a check is UNKNOWN |
| `nhc` | Everything else, UNKNOWN too | A check at or above `--fail-on` | Not used |

`--always-exit-zero` reports and exits 0 whatever happens, including a typo in
another flag. Use it in a Slurm Prolog or Epilog, where a non-zero exit drains
the node.

`--format json` gives one object with `state` and a `checks` list of `id`,
`state` and `message`. The one line formats are cut at 480 bytes (80 for
`npd`, its default message limit). Counts are shown, not who: `--details` adds
process IDs, user IDs, shared memory file names and every `cc-kata-config`
finding to the JSON. User names and
command lines are never printed.

Other options: `--root` for a container that has the node's `/` somewhere else,
`--slurm-conf-dir` (relative to the root), `--skip` to turn checks off,
`--ending-job` for the Epilog, `--expect-confidential`, `--conf-compute-file`,
`--gpu-memory-file`
and `--timeout` (default 2s).

### Limits

- Tested on made up `/proc`, `/sys` and `/dev` trees, and run once on a Linux
  host without Slurm or a GPU, and as a normal user on one with an NVIDIA GPU.
  The leftover checks had nothing to do there. The Slurm hooks and the NHC
  check have run in a [Slurm lab](#what-has-run-on-a-real-slurm). It ran inside
  [NPD on a kind node](INTEGRATIONS.md#node-problem-detector) without a GPU.
  Inside GCM it has run only in a
  [container with made-up data](INTEGRATIONS.md#inside-meta-gcm).
- The `cc-` checks were tested on made up trees and run on two Linux servers
  without SEV-SNP or TDX in use. They have not run on a host with SEV-SNP or TDX,
  in a confidential guest or with a GPU in CC mode.
- `gpu-fencing` reads the configuration. It does not prove the kernel filter is
  attached, and it does not read `gres.conf`. It follows `Include` lines where
  it can read the file, and neither the file nor a folder on the way to it is
  writable by everybody. It reads up to 8 deep, 1024 files and 8 MiB in all.
  A file it cannot follow gives UNKNOWN only when it comes after the setting.
  An `Include` line Slurm refuses (indented, written with `=`, or with more than
  a file name after it) gives UNKNOWN wherever it is.
  `Include` patterns with `*` are not followed, as Slurm does not either.
- Finding jobs needs `slurmstepd` in the job cgroups: cgroup v2 with
  `proctrack/cgroup` or `task/cgroup`, or cgroup v1 with `proctrack/cgroup`.
  Otherwise leftovers are reported as UNKNOWN. A `slurmd` set to run job steps
  as another user than root is not handled. Slurm that runs inside containers
  is not supported: `gpu-fencing` and the `leftover` checks show as not
  applicable when the node has no other sign of Slurm. Where job cgroups are on
  the node and no `slurmd` of its own is found, a `slurmstepd` in a container
  makes leftovers UNKNOWN.
- Outside the cgroups of jobs, a process that keeps forking can go unseen.
- A user with any job on the node may have processes and files from an older
  one, and they are not reported.
- A user with very many processes or open files can turn `leftover-gpu` into
  UNKNOWN. On fake trees on a busy server, 1,000 such processes with 50 files
  each took under 1s. With 5,000 of them the 2s default ran out, after the one
  holding a GPU had been found. With 20,000, or with 200 that had 5,000 files
  each, it ran out before anything was found. The result is then UNKNOWN, never
  OK.
- A file on a file system that stops answering, such as a tenant's FUSE mount,
  could hang a check in the kernel, where not even SIGKILL ends it. Files are
  examined with `statx` and `AT_STATX_DONT_SYNC` to avoid that, on amd64 and
  arm64. Reading the mappings of a process can still wait on its memory lock.
  So the example scripts stop waiting after 10 seconds (`GPUWARDEN_WAIT`). If
  the check survives SIGKILL, they note it in `/run` and start no other one
  while it is there, and say so in the log.
- `/tmp`, scratch folders and GPU memory are not checked. Use
  [`verify`](VERIFY.md) in a lab to test what a new job can read.
- A port check sees the address, not the program or whether a login was set up.
  A port bound to one network address is not reported.

## Admission and compliance policies

`deploy/policies/` holds five GPUWarden checks that one object is enough to
judge, written in CEL, so a cluster can report or stop them with tools it
already runs. They don't replace the scan. Everything that compares objects or
tenants is only in the scanner.

| Rule | Reports |
|---|---|
| GPW-001 | `hostIPC: true` |
| GPW-007 | the host's `/dev/shm` mounted into a pod |
| GPW-008 | a GPU, InfiniBand, IPMI or GPU driver path mounted from the host, or a directory above one |
| GPW-009 | GPUs asked for past the scheduler: `NVIDIA_VISIBLE_DEVICES` without a GPU request, a device mount or a CDI annotation (medium) |
| GPW-047 | an NVIDIA RuntimeClass on a pod that requests no NVIDIA GPU |

GPW-001 and GPW-007 apply to every tenant pod, with or without a GPU, as in the
scan: the pod that reads another pod's shared memory needs no GPU itself.

The same checks come in three forms. Use the one that matches your cluster.

| File | For | Existing objects | Result |
|---|---|---|---|
| `validatingadmissionpolicy.yaml` | Kubernetes 1.30 and later | not checked until they change | warning to the client and an audit log annotation |
| `kyverno.yaml` | Kyverno | checked by background scans | warning to the client and policy reports |
| `compliance-operator.yaml` | OpenShift with the Compliance Operator | checked by each scan | one pass or fail per rule |

All of them only report. Nothing is rejected until you change that.

The first two forms judge a new object, and an update that changes its pod
spec, ephemeral containers and images included. An update that leaves the pod
spec as it was is let through without a warning. GPW-009 also judges an update
that adds or changes a CDI annotation, on a running pod or in a template.

Expect warnings from node agents. Anything that mounts `/`, `/dev`, `/run` or
`/var/lib/kubelet` from the host is reported under GPW-008, monitoring, log and
storage agents among them, unless its namespace is left out.

### Platform namespaces

The policies leave out `kube-system`, `kube-public` and `kube-node-lease`.
Platform components that need host access, such as the GPU Operator, have to be
added by you, before you enforce anything:

- In the first two files, uncomment or add names under
  `key: kubernetes.io/metadata.name`. The API server sets that label from the
  namespace name, so a tenant can't change it to leave a policy. List exact
  names, and only of namespaces that exist: whoever can create a namespace
  could otherwise create one with a listed name.
- In the Compliance Operator file, add names to the first list of each
  expression.

This list is separate from the scan's `--platform-namespaces`.

On OpenShift the Compliance Operator rules also leave out `openshift` and
`openshift-*`. The first two files don't, because on plain Kubernetes anyone
who can create a namespace can use such a name. On OpenShift you can add this
to each ValidatingAdmissionPolicy and ValidatingPolicy under `spec` (not tried
on OpenShift):

```yaml
matchConditions:
  - name: not-openshift
    expression: "!(request.namespace == 'openshift' || request.namespace.startsWith('openshift-'))"
```

### Install

ValidatingAdmissionPolicy:

```bash
kubectl apply -f deploy/policies/validatingadmissionpolicy.yaml
```

The warnings show on `kubectl apply`. A pod made by a controller gets its
warning in the controller, where you don't see it, which is why Deployments,
StatefulSets, DaemonSets, ReplicaSets, ReplicationControllers, Jobs and
CronJobs are matched too. The `Audit` action only helps if API audit logging is
on.

Kyverno, after it is installed:

```bash
kubectl apply -f deploy/policies/kyverno.yaml
kubectl get policyreports -A
```

The file also holds a ClusterRole that lets Kyverno's reports controller read
`pods/ephemeralcontainers`.

Compliance Operator:

```bash
oc apply -f deploy/policies/compliance-operator.yaml
oc get customrules,tailoredprofiles -n openshift-compliance
```

Then bind the profile to a scan setting:

```yaml
apiVersion: compliance.openshift.io/v1alpha1
kind: ScanSettingBinding
metadata:
  name: gpuwarden
  namespace: openshift-compliance
profiles:
  - apiGroup: compliance.openshift.io/v1alpha1
    kind: TailoredProfile
    name: gpuwarden
settingsRef:
  apiGroup: compliance.openshift.io/v1alpha1
  kind: ScanSetting
  name: default
```

Each rule gives one result, pass or fail, named after the profile and the
rule, such as `gpuwarden-gpw-001`:

```bash
oc get compliancescan gpuwarden -n openshift-compliance
oc get compliancecheckresults -n openshift-compliance \
  -l compliance.openshift.io/scan-name=gpuwarden
```

The `default` ScanSetting scans on a schedule. To scan again now:

```bash
oc annotate compliancescan gpuwarden -n openshift-compliance \
  compliance.openshift.io/rescan=
```

### When a policy can't be evaluated

`failurePolicy` says what happens then. The files ship with `Ignore`.

| | `Ignore` | `Fail` |
|---|---|---|
| ValidatingAdmissionPolicy | An evaluation error or a broken policy setup lets the object in with no warning and no audit annotation | An evaluation error follows the binding's actions. A setup error rejects the request, even with `Warn` and `Audit` only |
| Kyverno | A webhook that fails or takes over 2 seconds is skipped, and the object gets in with no warning. Background scans report it later | Matched writes are rejected while Kyverno is down or slow |

With Kyverno's webhook not answering, each matched create or update waits the 2
seconds before it goes through.

A very large object can exhaust the memory of Kyverno's admission controller.
Under `Ignore` it can get in unreported. Under `Fail`, matched writes are
rejected until Kyverno is back. These policies can't prevent that. Raise the
admission controller's memory limit and run more than one replica. In the
Kyverno Helm chart these are
`admissionController.container.resources.limits.memory` and
`admissionController.replicas`
([values.yaml of 1.20.0](https://github.com/kyverno/kyverno/blob/v1.20.0/charts/kyverno/values.yaml)).
Neither measure was tested.

### Enforce

Do this after the warnings and reports have been quiet for a while.

- ValidatingAdmissionPolicy: in each binding, set
  `validationActions: ["Deny", "Audit"]`, and in each policy
  `failurePolicy: Fail`.
- Kyverno: in each policy, set `validationActions: ["Deny"]` and
  `failurePolicy: Fail`. With `Fail`, pods can't be created while Kyverno is
  down.
- The Compliance Operator only reports.

Set both settings. `Deny` with `Ignore` still lets a pod in when a policy can't
be evaluated. An object over the bounds under [Limits](#limits), such as a
container with 300 variables, is rejected under `Deny`.

Objects that already break a rule stay. Updates that leave their pod spec
alone still work, so they can be scaled, and they and their namespace can be
deleted. A change to their pod spec is rejected. So is every new pod they make,
after a restart or an eviction too.

### Limits

- A tenant chooses how big an object is, and the API server gives each
  expression a fixed budget. So the policies stop reading at a bound and report
  what is over it, and the scan has no such bounds:
  - GPW-007 and 008: a host path longer than 512 characters, or a host path in
    a pod with more than 64 volumes (the volume of the service account token
    counts).
  - GPW-009: more than 64 containers in one list, more than 256 variables in
    one container without a counted request, and, in a pod with a host path,
    more than 64 mounts in one container (the service account token
    that a pod gets counts), more than 4 whose path holds
    `nvidia-container-devices`, or one of those over 128 characters.
  - GPW-009: more than 256 annotations on a pod or template, more than 16
    that start with `cdi.k8s.io/` or name `nvidia.cdi.k8s.io`, or a value of
    one of those over 2048 characters.
  - A request is not counted in a container with more than 16 limits or more
    than 4 `nvidia.com/` names, and for GPW-047 in a list of more than 64
    containers.
- A request counts for GPW-009 and GPW-047 when the limit is above zero and the
  name is one NVIDIA's device plugin publishes (`nvidia.com/gpu` or a MIG
  profile, either with `.shared`), or
  `deviceclass.resource.kubernetes.io/` followed by `gpu.nvidia.com`,
  `mig.nvidia.com` or `vfio.gpu.nvidia.com`. Add what else is a GPU in your
  cluster to `extraGPUResources` (in the Compliance Operator file, the list
  bound to `extra`): `nvidia.com/vgpu`, `nvidia.com/pgpu`, model names such as
  `nvidia.com/a100`, and names your device plugin config renames. The scan
  reads the sharing config and the nodes for these.
- In a new pod or a workload template that sets `nodeName`, no request counts:
  the scheduler is skipped, and the kubelet drops a resource its node lacks.
  The scan looks the node up, so it can accept what these policies report. Pod
  updates, Kyverno background scans and pods read by the Compliance Operator
  count requests, since a running pod always has a `nodeName`.
- Without a counted request, GPW-009 reports `NVIDIA_VISIBLE_DEVICES` with any
  `valueFrom`, because the value can't be read here. The scan resolves
  ConfigMaps and fields of the pod. A variable that comes from `envFrom` or
  from the image is not seen.
- GPW-009 does not see a host path behind a PersistentVolume. The pod only
  names a claim, and admission can't look up the claim or its volume. The scan
  does, so keep running it, and don't let tenants create PersistentVolumes.
- GPW-009 reports a pod annotation that names an NVIDIA GPU or IMEX channel
  under `cdi.k8s.io/` or `nvidia.cdi.k8s.io`, with a GPU request too, as the
  scan does. It also reports a device named `none` or `void`, which the scan
  leaves out. Like the scan, it says nothing about devices of other kinds.
  An `nvidia.cdi.k8s.io` value that names a `management.nvidia.com/gpu` device
  gets no warning. NVIDIA's plugin injects nothing for it outside the
  namespaces you allow, and the scan lists it as not judged.
- GPW-009 reports a host path mounted under
  `/var/run/nvidia-container-devices` with a GPU request too. A mount with a
  `subPath` is left alone. A mount path with `..` that names that directory is
  reported without being resolved.
- The low GPW-047 finding, for a container without a request next to one that
  has one, comes from the scan only.
- Admission can't look up a ResourceClaim. A container that holds its GPU
  through DRA and also sets `NVIDIA_VISIBLE_DEVICES` is reported under GPW-009.
  The scan resolves the claim, and accepts it when it is certain to give an NVIDIA GPU.
  A pod under an NVIDIA RuntimeClass that holds its GPU only through DRA is
  reported under GPW-047 by these policies too, while the scan can accept it.
- GPW-047 goes by the RuntimeClass name: `nvidia`, `nvidia-cdi` or
  `nvidia-legacy`. The scan reads the class's handler. If your classes have
  other names, change `nvidiaRuntimeClasses` (in the Compliance Operator file,
  the list bound to `classes`). A cluster where the NVIDIA runtime is the
  default needs no RuntimeClass, and these policies don't see that. See
  GPW-046 and `gpuwarden verify`.
- Other workload kinds, DeploymentConfigs included, are judged when their pods
  are created.
- Kyverno as installed skips ReplicaSets at admission, and skips its own and
  the `kube-*` namespaces. Its background scan still reports ReplicaSets.
- Kyverno installs roles that let a namespace admin edit policy reports and
  create PolicyExceptions in their namespace. Exceptions are off by default. If
  you turn them on, never set `--exceptionNamespace` to `*` or to a namespace a
  tenant can write to. Don't treat a report in a tenant namespace as
  tamper-proof.
- The Compliance Operator rules give one result per rule and don't name the
  objects. Run `gpuwarden scan` to find them. They read pods, Deployments,
  StatefulSets, DaemonSets, Jobs and CronJobs. A ReplicaSet,
  ReplicationController or DeploymentConfig is judged through its pods.

### Remove

```bash
kubectl delete -f deploy/policies/validatingadmissionpolicy.yaml
kubectl delete -f deploy/policies/kyverno.yaml
oc delete scansettingbinding gpuwarden -n openshift-compliance
oc delete -f deploy/policies/compliance-operator.yaml
```

Run only the lines for what you installed.

### What has been tried

On Kubernetes 1.35.8 in kind, with ValidatingAdmissionPolicy and with Kyverno
1.20.0, as shipped and with `Deny` and `Fail`:

- The fixtures in `test/fixtures/policies` got the same answers as the scan,
  apart from the DRA case above and the ReplicaSet that Kyverno skips at
  admission. Kyverno's background reports listed that one too.
- Under `Deny` the bad objects were rejected and the good ones created. An
  object made before could be scaled, labeled and given other annotations, and
  a device annotation could be removed, but not added or changed.

Tried before the annotation check was added:

- Under `Deny` a changed pod spec was rejected, and objects made before could
  be deleted, with their namespace.
- Pods built to be as expensive as possible, up to about 1.2 MB, were reported
  by both, except for the memory case above under Kyverno.
- With Kyverno's processes stopped, a matched create took about 2 seconds.

Kubernetes 1.30 to 1.34 were not tried.

`test/policies` evaluates the expressions of all three forms on the fixtures
with the CEL library cel-go, and `make check` runs it. It does not stand in for
a cluster.

The Compliance Operator rules ran on a single-node OKD 4.20 cluster, with the
operator installed from its 1.9.2 catalog. That catalog points at `latest`
images, and the operator that ran reported 1.8.0-dev. Each rule failed on the
objects of the `caught` fixture and passed on the `pass` fixture. The bad
objects were also scanned one at a time. A ReplicaSet and a
ReplicationController with no replicas passed, since these rules read them
through their pods, and failed with one pod. The `dra` fixture was not run.

**Not tested: Red Hat OpenShift, the first two files on OpenShift or OKD, real
GPUs, a cluster with the GPU Operator, and a cluster of more than one node.**

## Collect on a schedule

`gpuwarden collect` runs the converters and a read-only read of pods and Jobs
from one configuration file, and writes a folder per run with a manifest of
what is complete. See [COLLECT.md](COLLECT.md). The manifests in
`deploy/collect/` grant get and list on pods and Jobs and nothing else.

```bash
gpuwarden collect --config collect.yaml --out runs
gpuwarden correlate --collection runs/run-20260302T060700Z-1a2b3c4d --sacct sacct.txt
```

## Roadmap

1. Scanner: more rules (service account level settings). Rules, platform
   tagging, the JSON schema (M1), the HTML report, the Slurm collector and the
   admission webhook, GPU sharing and node rules (GPW-030 to GPW-041) are in.
2. Verifier: probes for GPU memory, shared memory, scratch, network and GPU
   access without a request, the GPU metrics exporter and the cloud metadata
   service, with a positive control for each (`gpuwarden verify`). B2 to B4 passed on k3s
   and OKD, B1 passed on an RTX A6000 in Docker mode, and B1, B5 and B6 ran
   on a k3s node with an A100, with and without MIG ([GPU-LAB.md](GPU-LAB.md)).
   Still open: more than one GPU or node.
3. Telemetry agent and anomaly model. A first version exists (`gpuwarden agent`,
   `gpuwarden anomaly`, `deploy/agent/`, see [docs/TELEMETRY.md](TELEMETRY.md)).
   It has run on one GPU host (40 GPU processes matched), on two k3s nodes with
   an A100 each ([GPU-LAB.md](GPU-LAB.md#what-ran-on-two-nodes)) and on synthetic
   data. Still open: streaming detection, long runs on real work, and the
   Prometheus alerts on `anomaly` results.

## Safety

Active probes are for clusters you operate or have written permission to
test. The `broken` modes and `lab/e4-broken.yaml` are for an isolated lab
only.
