# Telemetry agent and anomaly model

This is a first version. It runs on synthetic data and fake `/proc` trees in
tests. The agent has also run on a GPU host (an RTX A6000, outside a
cluster), where it matched 40 GPU processes to their devices by device
number. As a DaemonSet it has run once, on a one node k3s with an A100 under a
4 minute load ([GPU-LAB.md](GPU-LAB.md)). The anomaly thresholds were not tuned on real tenant traffic. Treat them as
starting values, and the DCGM parsing as checked only against that one host.
Output of dcgm-exporter 4.8.4 and 4.10.0 was recorded separately, see
[DCGM metric names](#dcgm-metric-names).

## What it is

- `gpuwarden agent`: a read-only process for one node, meant to run as a
  DaemonSet. Every `--interval` (15s) it writes JSON lines
  ([schema](telemetry-schema.md)) to stdout or `--out`, and serves `/metrics`
  (its own counters) on `--listen` (`:9402`).
- `gpuwarden anomaly --in telemetry.jsonl`: runs the anomaly model over a
  recording and prints findings (`--format text|json`, `--fail-on low|medium|high`).
  Exit codes: 0 done (also with high findings, unless `--fail-on` is set: the
  default is never), 1 a finding at or above `--fail-on`, 2 usage error or
  unreadable input, 3 the file held no records, so nothing was checked.
  Tuning flags are validated: `--window` and `--min-samples` must be at least
  1 and `--k` greater than 0, otherwise exit 2.
- `gpuwarden correlate`: joins a recording with saved `sacct` output and
  flow records and runs the cross-layer rules. See [CORRELATE.md](CORRELATE.md).

The agent writes nothing to the cluster. Its RBAC is `get`/`list` on pods, plus
`get`/`list` on `deviceclasses`, `resourceclaims` and `resourceclaimtemplates`
in `resource.k8s.io`, which it reads only when a pod on its node has DRA
claims. A unit test checks that the manifests grant no write verb and no other
resource. See [RBAC scope](#rbac-scope).

## What it sees

| Source | Needs | Gives |
|---|---|---|
| Pod inventory | in-cluster service account, or `--pods-file` | pods on the node and their GPU request (see below) |
| DCGM exporter | `--dcgm-url` | GPU memory and utilization per pod, container and GPU |
| `/proc` | `--host-pid`, and `hostPID: true` on the pod | processes that hold an NVIDIA device open, mapped to a pod by cgroup path |

A GPU request counts NVIDIA GPUs only, the kind the DCGM exporter reports use
of, and resources the scheduler backed with a DRA claim. A pod with `nodeName`
can ask for a resource its node does not have, so a name alone does not prove a
GPU.

- With node access the agent counts an NVIDIA GPU name only when its node
  offers it.
- Without node access, which is the default, it takes these names on trust:
  `nvidia.com/gpu`, MIG profiles, either with `.shared`, and `nvidia.com/gpu.*`.
  **The limit:** a request the node cannot serve can still count as a GPU
  request, and then ANM-001 is not raised for that pod. Other renamed resources
  and vGPU names count as no request, which can raise ANM-001 where none is due.

Node access is opt-in: `agent.nodeAccess=true` in the Helm chart, or the
commented block in `deploy/agent/02-rbac.yaml`. Without it the agent asks for
its Node once, logs that it was refused and goes on.

What `/proc` shows depends on the pod:

- Without hostPID (the default), `/proc` only has the agent's own container.
  The `/proc` source is useless there, so it is off unless you pass
  `--host-pid`. The agent does not claim anything about other pods.
- With hostPID, `/proc` lists every process on the node. Reading
  `/proc/<pid>/fd` of other users' processes needs root or `CAP_SYS_PTRACE`.
  Processes the agent cannot inspect are counted in
  `gpuwarden_agent_proc_unreadable_processes`. If that number is not near zero,
  the process view is incomplete.
- A file descriptor counts as an NVIDIA device by what it points at, not by
  its name. The agent calls `stat` on `/proc/<pid>/fd/<n>` (which follows the
  link), and requires a character device with major 195 (`nvidia*`,
  `nvidiactl`) or a major that `/proc/devices` lists for `nvidia-uvm`,
  `nvidia-caps`, `nvidia-nvlink`, `nvidia-nvswitch` or `nvidia-modeset`
  (read once per round). A tenant can `mknod` or bind-mount a device under
  another name where policy allows it, so the name proves nothing. Only if
  `stat` fails does the `/dev/nvidia` path prefix decide. The record says
  which one matched in `deviceMatch` (`device` or `path`). Non-Linux builds
  always use the path.
- The pod mapping reads the cgroup path (systemd and cgroupfs drivers, cgroup
  v1 and v2, containerd, CRI-O and Docker names). A path with `kubepods` but no
  UID the inventory knows is an unknown pod (ANM-006). Other layouts count as
  host processes, which are reported at low severity unless allowlisted.
- For a process in a Slurm job cgroup the agent also records the job
  (`slurmJob`), from the cgroup path only. `gpuwarden correlate` uses it with
  `--scontrol-jobs`, see [CORRELATE.md](CORRELATE.md#slurm-which-job-holds-which-gpu).
  The agent has done this on the nodes of a Slurm 25.11.9 in containers, with
  made-up GPU device files, not on a node with GPUs.

## DCGM metric names

dcgm-exporter 4.9.0 renamed the two metrics the agent reads and changed their
units. The agent reads both sets and takes the unit from the name, never from
the size of the value.

| Exporter | Memory | Utilization |
|---|---|---|
| up to 4.8.4 | `DCGM_FI_DEV_FB_USED`, MiB | `DCGM_FI_DEV_GPU_UTIL`, percent |
| 4.9.0 and later (checked through 4.10.0) | `DCGM_FI_DEV_FB_USED_BYTES`, bytes | `DCGM_FI_DEV_GPU_UTIL_RATIO`, 0 to 1 |

The names come from `etc/default-counters.csv` at the tags 4.8.4, 4.9.0 and
4.10.0 of NVIDIA/dcgm-exporter, and the unit change from the 4.9.0 release
notes. GPU Operator v26.7.3 is set to use exporter 4.9.0, v26.7.2 uses 4.8.4.
An exporter with its own metric list serves whatever names that list has.
Output was recorded from real exporters 4.8.4 and 4.10.0 on one RTX A6000 in
Docker, with the GPU idle. The tests parse those recordings
(`pkg/telemetry/testdata`), with identifiers replaced and the metric list cut
to the memory and utilization fields. Both gave the same utilization, 0, and
the same memory within 1 MiB.

The recordings have no pod labels, so nothing about Kubernetes labels was
tested on real output. A non-zero utilization, the odd cases below and exporter
4.9.0 itself are covered only by text written by hand.

The records keep MiB and percent whatever the source was. How odd input is
treated:

- A GPU or MIG instance with a metric under both names: the new name wins. The old one is used
  only if the new one is unusable.
- A negative value under a new name, or NaN or infinity under any name, is
  dropped and counted in `gpuwarden_agent_dcgm_invalid_samples`.
- Utilization above fully busy (a ratio above 1, or above 100 under the old
  name) becomes 100 percent. The exporter adds up the processes of a pod, in
  4.8.4 as in 4.9.0, so such a value means a very busy pod. A pod that stays
  there reads as a flat 100.
- Apart from that cap, values under the old names are passed through as
  served.
- MIG: one record per pod, container and GPU. Memory is the sum over the
  instances (`GPU_I_ID`) the container holds. Utilization is that of the
  busiest one, not of the whole GPU, because instances differ in size. Rows
  that differ only in `vgpu` (a shared GPU) are not added up.
- Only memory or only utilization: the record holds the one that is there and
  leaves the other field out. The agent logs it when it changes, and
  `gpuwarden_agent_dcgm_missing_metrics` is 1.
- Neither: the scrape fails. The agent logs that GPU coverage is missing,
  counts a `dcgm` source error and sets
  `gpuwarden_agent_dcgm_missing_metrics` to 2. The error is logged when it
  starts, not on every round. With `--once` and no other source, it exits 1.
- The exporter cannot be reached or answers with an error: a source error,
  logged every round, with `gpuwarden_agent_dcgm_missing_metrics` at 2 and the
  other two DCGM gauges at 0.

The recording itself has no field for missing coverage. `gpuwarden anomaly`
over a recording made while the exporter served nothing usable finds no GPU
usage and cannot tell why, so watch the agent's log and `/metrics`.
`gpuwarden anomaly` also counts a missing utilization or memory value as 0 in
its baselines.

## What it cannot see

- DCGM attributes GPUs to pods through the kubelet pod-resources API, so it
  only knows pods that got a device from the device plugin. A pod that bypasses
  the plugin (privileged, `NVIDIA_VISIBLE_DEVICES=all`, a mounted `/dev/nvidia*`)
  has no pod label in DCGM, and its usage shows up unattributed. Only the
  hostPID `/proc` scan can catch that, and it tells you who holds the device,
  not how much it uses.
- Time slicing and MPS: several pods share one GPU, DCGM reports per process
  differently depending on the setup. Attribution can be missing or merged.
- MIG: counted in the GPU request, but per-instance DCGM labels differ between
  versions. Not tested on real output.
- An exporter started with the old Kubernetes label names (`pod_name`,
  `pod_namespace`, `container_name`): the agent does not read those, so all
  usage shows up unattributed.
- Processes that open the device and close it between two rounds (15s).
- Network, CPU and disk use. This is GPU only.
- Anything inside a VM-based runtime (Kata): the host `/proc` does not show the
  guest's processes.

## Privacy

Records hold names and numbers: node, namespace, pod name, pod UID, container
name, GPU index and UUID, PID, device file names, memory and utilization. The
agent reads, for processes that hold a GPU device, the short process name
(`/proc/<pid>/comm`) and the executable path (the `/proc/<pid>/exe` link), so
that host processes can be allowlisted. It does not read command lines,
environment variables, file contents, network traffic, logs or workload data. Pod names and namespaces can still say
something about a tenant's project, so treat the output as internal. It is
not anonymized. Retention is up to whatever collects stdout or the file.

## Anomaly model

No machine learning, no randomness. The same file gives the same findings.

Rules (severity high, score 90 to 100, except ANM-006 and ANM-007), ANM-001,
ANM-002, ANM-005 and ANM-007 only evaluated when the round has a pod inventory for the node:

| ID | Fires when |
|---|---|
| ANM-001 | a pod that requests no GPU has GPU memory or utilization attributed to it |
| ANM-002 | a process in a pod that requests no GPU holds `/dev/nvidia*` open |
| ANM-006 | a process holds an NVIDIA device but its pod UID is not in the node's inventory (static pod, pod created after the inventory read, forged cgroup): medium, "GPU device held by a process in an unknown pod (uid ...)". A process outside any `kubepods` cgroup is a host process: low, unless its comm or exe is in `--host-allow` |
| ANM-007 | a pod that requests no GPU uses one (memory, utilization, or a process holding `/dev/nvidia*`), and it has DRA claims (`spec.resourceClaims`) that could not be resolved to a device class: medium, "may or may not be backed by a GPU claim". The agent resolves claims through `resource.k8s.io`; without that API or the RBAC for it no claim is credited as a GPU, so a pod with a harmless claim cannot hide unaccounted GPU use behind it. A claim that resolves to a non-GPU class is not unresolved, and ANM-001 still applies |
| ANM-005 | a namespace has GPU usage on a node where it has no pod with a GPU request, and the usage is attributed to a pod that is not on the node's pod list |

Statistical checks, per (node, namespace, metric) series, with the metrics
`gpu_fb_used_mib` (sum over the namespace's pods) and `gpu_util_percent` (max).
The series is per node because agents tick independently, so a cluster-wide sum
per timestamp would not line up.

| ID | Fires when | Severity |
|---|---|---|
| ANM-003 | a value is more than K robust standard deviations above the median of the last `--window` samples (sigma = 1.4826 x MAD, with a floor of 1% of the median or 1) | low from K, medium from 2K, never high |
| ANM-004 | the EWMA (alpha 0.3) stays at least K/2 sigma above the median for 4 rounds while no single value is a spike | low |

Defaults: window 60, minimum 12 samples, K = 8. The score is
`min(100, 50 x z / K)`. Every finding has a reason in plain language, the
first and last time it was seen, and a count. Repeats with the same ID, node,
namespace, pod and metric are merged.

Things to know:

- Statistics alone never rate high, because a legitimate job starting looks
  like a spike. Rules rate high because they compare against what the pod asked
  for, not against history.
- The baseline adapts. A sustained change becomes the new normal after about
  half a window, and a slow ramp can stay under K. ANM-004 narrows that gap a
  little, it does not close it.
- A namespace's series only gets a point in rounds where it has usage records,
  so a namespace that is idle most of the time has a thin baseline.
- Platform exemption. The GPU Operator's DaemonSets hold the device without a
  request, so ANM-001 is suppressed for pods in `gpu-operator` or
  `nvidia-gpu-operator` whose name starts with `nvidia-dcgm-exporter-`,
  `nvidia-device-plugin-`, `nvidia-container-toolkit-`,
  `nvidia-driver-daemonset-`, `gpu-feature-discovery-`,
  `nvidia-operator-validator-` or `nvidia-mig-manager-`. If the inventory
  records the pod's owner (`ownerKind`), it must be a DaemonSet. The exemption
  does not touch ANM-002 or ANM-005. It is keyed on namespace and name because
  a bare namespace name is not trustworthy. On a cluster where tenants can
  create namespaces and DaemonSets, one could still copy that namespace and
  name, so reserve those namespaces (admission policy) as well.
- `--ignore-namespaces` is empty by default. Anything listed is skipped by
  every rule, so a tenant who can create a namespace with that name can hide
  its GPU use from the model. Use it only for namespaces tenants cannot create.
  The baselines (ANM-003, ANM-004) never skip a namespace.
- `--host-allow` (empty by default) lists comm names or exe paths of host
  processes allowed to hold a GPU device, for example `nvidia-persistenced`.
- K = 8 was picked because K = 6 gave a false spike on one of five clean
  synthetic days (n = 60 makes the MAD estimate noisy). Synthetic noise is
  Gaussian. Real GPU load is not, so expect to tune.
- A GPU request is read from the pod spec. A pod that requests a GPU through a
  resource name the agent does not know (for example a vendor-specific one) is
  seen as requesting none.

Try it without a cluster:

```
go test ./pkg/anomaly -run TestEachInjectedAnomalyIsDetected -v
```

`telemetry.Synthetic` (pkg/telemetry/synth.go) builds clean or injected data,
for use in tests.

## Running it

There is one image for the whole tool. The release workflow pushes
`ghcr.io/<owner>/gpuwarden:<tag>`, and the manifests name
`ghcr.io/gustcol/gpuwarden:v0.1.0`. Its entrypoint is `gpuwarden`, so the
DaemonSet's `args: [agent, ...]` runs `gpuwarden agent`. To use your own, build
and push the image (see `Dockerfile`) and put its name in the `image:` line of
`deploy/agent/03-daemonset.yaml` (and `optional/hostpid.yaml`), or let the lab
kit do it for you: `AGENT_IMAGE=<name>` makes `lab/nebius/run-tests.sh` rewrite
that line in a copy of the manifests before it applies them. Then:

```
kubectl apply -f deploy/agent/        # or: oc apply -f deploy/agent/
kubectl -n gpuwarden-system logs ds/gpuwarden-agent > telemetry.jsonl
gpuwarden anomaly --in telemetry.jsonl
```

Edit the image (pin by digest) and `--dcgm-url` in
`deploy/agent/03-daemonset.yaml` first. The default URL assumes the DCGM
exporter answers on the node IP at port 9400, which needs `hostPort` or
`hostNetwork` on the exporter. The GPU Operator does not do that by default.
If your exporter is only behind a Service, a node-local URL does not exist and
you will get another node's data, so set up the port or leave `--dcgm-url` out
(the agent then writes only the inventory).

### Default variant

No hostPID, no host mounts, non-root, read-only root filesystem, all
capabilities dropped, seccomp `RuntimeDefault`. The namespace is labeled
`restricted`. On OpenShift it is admitted by `restricted-v2`: `runAsUser` is
deliberately not set, so OpenShift assigns one from the namespace range. The
image's own user is 65532.

### hostPID variant (opt in)

`deploy/agent/optional/hostpid.yaml` adds `gpuwarden-agent-hostpid`: hostPID,
root, `CAP_SYS_PTRACE` only, SELinux type `spc_t`, and relabels the namespace
`privileged`. Delete the default DaemonSet first so a node does not run two
agents.

The risk: this pod can inspect every process on the node. A compromised agent
is then a good foothold. The code only does `readlink` on `/proc/<pid>/fd` and
reads `/proc/<pid>/cgroup`, but the pod's power is larger than the code's
use of it. No hostPath mount is needed, hostPID already exposes `/proc`.

OpenShift: apply `deploy/agent/optional/openshift-scc.yaml` as a cluster
admin. It creates a narrow SCC `gpuwarden-agent-hostpid` (host PID, RunAsAny,
`SYS_PTRACE`, no privileged, no host network, IPC or paths) bound to the
`gpuwarden-agent` service account. The SELinux part (`spc_t`) is a best guess
from how container_t policy works and has not been tried on a cluster, so
check `oc get events -n gpuwarden-system` and the AVC log if the agent reports
many unreadable processes.

## RBAC scope

The agent's ClusterRole is `get` and `list` on `pods`, plus `get` and `list`
on the three DRA kinds named above. The DRA grant is cluster-wide too and
exposes claim and device class specs (class names and selectors, not secrets).
Drop that rule if you do not use DRA: the agent keeps working and reports GPU
use by pods with claims as ANM-007. The pods grant is cluster-wide. Listing pods exposes every pod spec in the cluster:
images, command lines, environment variables (including values set inline),
volume and service account names, node placement. The agent asks only for its
own node (`GET /api/v1/pods?fieldSelector=spec.nodeName=<node>`), and drops
everything but names, UID, owner kind and GPU resources. But Kubernetes RBAC
cannot enforce that: it has no field-selector restriction on a rule, so the
service account token could list all pods. Treat a compromise of the agent as
a read of all pod specs, and protect the token accordingly (the pod runs with
a projected, rotating token and no extra mounts).

With node access (opt-in, see [What it sees](#what-it-sees)) the ClusterRole
also has `get` on `nodes`. RBAC cannot limit that to the agent's own node, so
the token can read any Node object by name.

A narrower option for later is to not use the API server for the inventory:
the kubelet's PodResources API (a local unix socket) lists the pods and
devices on the node only, and the kubelet's own read-only pod endpoint is
node-local too. Both need a host mount or kubelet auth, which is its own
trade-off, and have not been tried here.

## Metrics

`gpuwarden_agent_collections_total`, `gpuwarden_agent_records_total{type}`,
`gpuwarden_agent_source_errors_total{source}`,
`gpuwarden_agent_last_collection_timestamp_seconds`,
`gpuwarden_agent_dcgm_unattributed_samples`,
`gpuwarden_agent_dcgm_invalid_samples`,
`gpuwarden_agent_dcgm_missing_metrics`,
`gpuwarden_agent_proc_scanned_processes`,
`gpuwarden_agent_proc_unreadable_processes`.

## Not done yet

- Streaming the model (it runs offline over a file only).
- A test in a cluster with GPUs: pod labels on real exporter output, and a
  busy GPU under the new names.
- A way to ship records off the node besides the log pipeline.
- Alert routing is up to your Alertmanager. `anomaly --metrics` and the example
  rules ([INTEGRATIONS.md](INTEGRATIONS.md#prometheus-output)) have not run on a
  cluster.
