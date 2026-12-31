# Telemetry agent and anomaly model

This is a first version. It runs on synthetic data and fake `/proc` trees in
tests. The agent has also run on a GPU host (an RTX A6000, outside a
cluster), where it matched 40 GPU processes to their devices by device
number. As a DaemonSet it has run on a one node k3s with an A100, and on two
k3s nodes with an A100 each, where its records matched the four short jobs that
ran ([GPU-LAB.md](GPU-LAB.md#what-ran-on-two-nodes)). The anomaly thresholds were not tuned on real tenant traffic. Treat them as
starting values, and the DCGM parsing as checked only on these machines.
Output of dcgm-exporter 4.8.4 and 4.10.0 was recorded separately, see
[DCGM metric names](#dcgm-metric-names).

## What it is

- `gpuwarden agent`: a read-only process for one node, meant to run as a
  DaemonSet. Every `--interval` (15s) it writes JSON lines
  ([schema](telemetry-schema.md)) to stdout or `--out`, and serves `/metrics`
  (its own counters) on `--listen` (`:9402`). The node name comes from
  `--node` (default `$NODE_NAME`, then the host name). `--once` collects one
  round and exits. `--kube auto|on|off` says whether to read the pod inventory
  from the API server, by default only inside a cluster. `--proc-root` is the
  proc mount that `--host-pid` scans (default `/proc`). If you collect GPU
  usage for [`correlate`](CORRELATE.md), keep the interval at 3 minutes or
  less: XLR-002 needs 10 utilization values in 30 minutes, and is `degraded`
  above that.
- `gpuwarden anomaly --in telemetry.jsonl`: runs the anomaly model over a
  recording and prints findings (`--format text|json`, `--fail-on low|medium|high`).
  Exit codes: 0 done (also with high findings, unless `--fail-on` is set: the
  default is never), 1 a finding at or above `--fail-on`, 2 usage error or
  unreadable input, 3 the file held no records, so nothing was checked.
  Tuning flags are validated: `--window` and `--min-samples` must be at least
  1, `--k` and `--idle-after` greater than 0, and `--idle-util` above 0 and at
  most 100, otherwise exit 2.
- `gpuwarden correlate`: joins a recording with saved `sacct` output and
  flow records and runs the cross-layer rules. See [CORRELATE.md](CORRELATE.md).

Every round ends with a `heartbeat` record, also when there is nothing else to
write ([XLR-040](CORRELATE.md#agent-heartbeat-xlr-040)).

The agent writes nothing to the cluster. Its RBAC is `get`/`list` on pods, `get`
on nodes, plus `get`/`list` on `deviceclasses`, `resourceclaims` and
`resourceclaimtemplates` in `resource.k8s.io`, which it reads only when a pod on
its node has DRA claims. A unit test checks that the manifests grant no write verb and no other
resource. See [RBAC scope](#rbac-scope).

## What it sees

| Source | Needs | Gives |
|---|---|---|
| Pod inventory | in-cluster service account, or `--pods-file` | pods on the node and their GPU request (see below) |
| DCGM exporter | `--dcgm-url` | GPU memory and utilization per pod, container and GPU, and the last driver fault code per GPU |
| `/proc` | `--host-pid`, and `hostPID: true` on the pod | processes that hold an NVIDIA device open, mapped to a pod by cgroup path |

A GPU request counts NVIDIA GPUs only, the kind the DCGM exporter reports use
of, and resources the scheduler backed with a DRA claim. A pod with `nodeName`
can ask for a resource its node does not have, so a name alone does not prove a
GPU.

A request counts once a container of the pod has started, or in a round that
attributes GPU use to the pod: a kubelet can hold a pod that never starts.

- With node access, which is the default, the agent counts an NVIDIA GPU name only when its node
  offers it.
- Without node access it takes these names on trust:
  `nvidia.com/gpu`, MIG profiles, either with `.shared`, and `nvidia.com/gpu.*`.
  **The limit:** a request the node cannot serve can still count as a GPU
  request, and then ANM-001 is not raised for that pod. Other renamed resources
  and vGPU names count as no request, which can raise ANM-001 where none is due.

To take node access away, set `agent.nodeAccess=false` in the Helm chart, or
delete the rule for `nodes` in `deploy/agent/02-rbac.yaml`. The agent then asks
for its Node once, logs that it was refused and goes on. Up to 0.4.0 node access
was off by default, and `helm upgrade --reuse-values` keeps it off.

When a device plugin stops or the kubelet restarts, the name stays on the Node
and requests still count. If a Node object is deleted and registered again while
the plugin is away, the name is gone, and ANM-001 can report a GPU pod that kept
running until the plugin is back.

What `/proc` shows depends on the pod:

- Without hostPID (the default), `/proc` only has the agent's own container.
  The `/proc` source is useless there, so it is off unless you pass
  `--host-pid`. The agent does not claim anything about other pods.
- With hostPID, `/proc` lists every process on the node. For a process of
  another user the agent needs root and two capabilities:
  `CAP_DAC_READ_SEARCH` to list `/proc/<pid>/fd` (the directory has mode 0500
  and belongs to the process's user) and `CAP_SYS_PTRACE` to read the links in
  it ([proc_pid_fd(5)](https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html)).
  Root with only one of them misses every process that does not run as root.
  Processes the agent cannot inspect are recorded, see
  [When processes cannot be read](#when-processes-cannot-be-read).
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
  v1 and v2, containerd, CRI-O and Docker names). With the cgroupfs driver on
  cgroup v2, the agent sees other pods as `/../../pod<uid>/<id>`, from inside
  its own cgroup namespace and without the word `kubepods`. A path that climbs
  out like that and starts with `pod<uid>`, or with `besteffort` or `burstable`
  and then `pod<uid>`, is a pod. A `pod<uid>` anywhere else does not count, so
  a cgroup made inside a pod cannot pass for another pod. A privileged
  container can write the node's cgroups and so pass as another pod, but it
  already controls the node. Both drivers were seen on kind. A `kubepods`
  name counts as a pod's only where kubelet puts pods: not below a service, a
  scope or a container's cgroup. Pods directly below the units of containerd,
  k3s or RKE2 are read; no real node was seen with the k3s and RKE2 layouts.
  When the runtime's cgroup driver differs from the kubelet's below the unit
  of MicroK8s or `k0sworker.service`, or a kind node shares the host's cgroup
  namespace (cgroup v1), a real pod shows as `unjudged`.
  A name elsewhere gives `cgroup: unjudged`: it is neither a pod nor a plain
  host process. ANM-006 reports it at medium, `--host-allow` does not cover
  it, and no job or pod is named for it. A cluster run inside a Docker
  container looks like this from the host. A name below the node's
  `user.slice`, the first directory of the path, is ignored. So the real pods of a rootless cluster whose cgroups are there count
  as host processes and lose their pod link. A process of a Slurm job stays the
  job's, whatever names it made below its cgroup. A path with `kubepods` in a pod's place but no
  UID the inventory knows is an unknown pod (ANM-006). Other layouts count as
  host processes, which are reported at low severity unless allowlisted.
- For a process in a Slurm job cgroup the agent also records the job
  (`slurmJob`), from the cgroup path only. `gpuwarden correlate` uses it with
  `--scontrol-jobs`, see [CORRELATE.md](CORRELATE.md#slurm-which-job-holds-which-gpu).
  The agent has done this on the nodes of a Slurm 25.11.9 in containers, with
  made-up GPU device files, not on a node with GPUs.

## When processes cannot be read

A round in which the agent could not read all open files of every process, or
could not scan `/proc` at all, gets `source_state`
[records](telemetry-schema.md#source_state-source-proc-dcgm-or-kube) with the state `error`:
one with the number for the node, and one for each pod whose processes were
among them, found through `/proc/<pid>/cgroup`, which stays readable. With
`--slurm-node` there is also one for each Slurm job, at most 256 a round, and
the record of the node counts the rest in `unreadableJobsOmitted`. A process of
a job that was read only in part is still written with its job and the device
numbers that were seen; a device name over 256 bytes is cut there. A
process that exited during the scan is not counted. A process also counts when the agent
gave up on part of it: the time ran out, it has more device names than are kept
(64 GPU nodes and 64 others), or one name is longer than 256 bytes. The agent
logs a line the
first time, and `gpuwarden_agent_proc_unreadable_processes` holds the number.
A round in which everything was read gets one `ok` record, next to its other
records. A round with nothing else gets none, so that it does not look like a
round with records. An `error` record is written even then, because leaving it
out would hide the gap.

A host view with an `error` is incomplete. It is never a clean result and never
a finding by itself:

- `gpuwarden anomaly` prints a note with the pods concerned (all of them in the
  JSON field `unreadPods`), and counts ANM-002, ANM-006 and ANM-007 as run over
  part of the data at best (`--metrics` shows that). A recording with nothing
  but state records exits 3. Otherwise the exit code does not change.
- `gpuwarden correlate` marks the host layer `degraded`, or `unreadable` when
  no GPU process was recorded at all, so the run exits 3. Where a finding says
  that no process of a pod held a GPU, the text adds that not every process
  could be read. Findings and severities stay as they are, because a tenant
  must not lower them by being unreadable.

A pod that is unread round after round, while others are read, deserves a look:
a tenant can cause this on purpose. A script that relies on the exit code of
`anomaly` will not notice it, because that code does not change. `correlate`
exits 3, unless you pass `--allow-skipped`, or 1 when `--fail-on` is met.

Both also note a node that has GPU process records and no state record at all,
as in a recording from a 0.1.0 agent.

Version 0.1.0 of `anomaly` and `correlate` does not know these records.
`anomaly` 0.1.0 counts them in its record total and judges nothing from them,
so a recording of nothing but states exits 0 there. Upgrade the reader with the
agent.

### The closer look at pods

`/proc/<pid>/fd` shows the file table of the main thread only, and only what is
open. For a process in a pod cgroup (the pod's name and claims play no part)
that shows no GPU there, the agent also reads:

- the files of its other threads that do not share that table (`kcmp` tells,
  and without it every thread is read). This covers a thread that unshared its
  table, and a main thread that exited;
- the `/dev/nvidia*` paths in `/proc/<pid>/maps`, which stay after a mapped
  device is closed. A mapping does not name the device number, so of a pod only
  the path can tell (`deviceMatch` is `path`).

A thread can hand a device to a new thread and exit. So the agent lists the
threads right before it reads them, and lists them again afterwards. If a
listed thread was gone before it could be read, it lists once more. After four
listings that each lost a thread, the process counts as unreadable. A program
that starts threads all the time shares one table among them, so it is read.

With `--slurm-node` the processes of Slurm jobs get the same look. There it
matters which GPU a job holds, so their other threads are read also when the
main thread already shows a GPU, and their mappings are read always: a job can
hold one GPU open and another only as a mapping, under any other name for one of
the node's device files. A mapping names its file by
file system and inode. The agent looks that file up among the node's
`/dev/nvidia<N>`, as the first process sees them (`/proc/1/root/dev`), and among
the device files that any process has open, and writes that GPU's number. A
mapping of a `/dev/nvidia<N>` path that is none of these may be of any GPU: the
record has the path only (`deviceMatch` is `path`), the process counts as
unreadable, and `correlate` names no owner for load on that GPU. A container
that makes its own `/dev` has device files of its own: a mapping of one is known
only while some process has that file open.

On two Slurm nodes with a real driver, the mappings of a CUDA job named the same
file system and inode as the node's `/dev/nvidia0`. Each node had one GPU, so a
job that holds one GPU open and maps another has been tested on a made-up
`/proc` only.

### How much the agent reads

A tenant decides how many open files, threads and mappings its processes have.
The agent reads fd and task directories 256 entries at a time and `maps` a
line at a time, and it keeps only device names, within the limits above.

The look at the fd directories of all processes has a budget of 4 seconds a
round, and the closer look at pod processes (and at those of Slurm jobs with
`--slurm-node`) has 2 seconds. Each pod, each Slurm
job and the rest of the host get an equal part of the time that is left, and a
different one goes first each round. What does not fit in its part gets another
turn if the others left time. A process that still did not fit counts as
unreadable, is named with its pod, and is shown in
`gpuwarden_agent_proc_budget_skipped_processes`. So a pod can make itself
unreadable, which is reported, but it should not take the whole round from the
others.

With `--slurm-node`, reading the maps of job processes is what takes longest in
the closer look. On a server, 64 job processes with 10,000 mappings each took
about 0.4 s a round, and 128 with 40,000 each took 1.9 s, close to the budget.
On a node that needs more than the 2 s, the processes that did not fit count as
unreadable, so their jobs are not named as owners and nothing reads as clean.

### No unreadable process is not a complete view

`gpuwarden_agent_proc_unreadable_processes` at 0 does not prove that the agent
saw every use of a GPU. It does not see:

- a descriptor held only as an io_uring registered file, or in flight over a
  Unix socket;
- a mapping of a device node whose path does not start with `/dev/nvidia`,
  after the descriptor is closed;
- the other threads and the mappings of processes outside pods, except those of
  Slurm jobs with `--slurm-node`;
- a device opened and closed between two rounds;
- a device passed along a chain of short processes, each gone before it is
  read. The list of processes is taken once, at the start of a round, and a
  process that has exited is not counted;
- a thread handoff that is never caught, for example one timed to the agent's
  reads.

The first two were not tested.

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

The recordings have no pod labels. Those, and a GPU at 100% utilization, were
read from the exporter of GPU Operator v26.7.3 on
[two nodes with an A100 each](GPU-LAB.md#what-ran-on-two-nodes). The odd cases
below are covered only by text written by hand.

The last driver fault code was renamed in 4.9.0 as well, from
`DCGM_FI_DEV_XID_ERRORS` to `DCGM_FI_DEV_XID_ERROR`
([default-counters.csv at 4.10.0](https://github.com/NVIDIA/dcgm-exporter/blob/4.10.0/etc/default-counters.csv)).
The agent reads both.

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

The recording has no field for missing DCGM coverage. `gpuwarden anomaly`
over a recording made while the exporter served nothing usable finds no GPU
usage and cannot tell why, so watch the agent's log and `/metrics`.
`gpuwarden anomaly` also counts a missing utilization or memory value as 0 in
its baselines.

### Zeros that are not a measurement

On a shared GPU the exporter can name pods and give 0 for each, while the load
stands on a line without a pod. It was measured on one A100 (driver 580.196.07,
dcgm-exporter 4.9.0, image 4.7.0-4.9.0) with two pods and
`KUBERNETES_VIRTUAL_GPUS=true`: with time slicing, with and without `hostPID`,
and with MPS. Both pods were named with utilization 0 and memory 0, the GPU was
busy, and a third line without a pod carried the values. By default, with time
slicing, the exporter named one pod only: mostly the idle one while the other
was busy, and always the same one while both were. Under MPS `nvidia-smi pmon` puts the load on the MPS server
process, which belongs to no tenant pod, so there neither the exporter nor the
process view names the tenant.

The agent leaves such a zero out and sets `zeroUnknown` on the record, when the
line without a pod of that GPU or MIG instance shows load and every pod named on
it shows 0. Utilization and memory are judged separately. The rules that read
usage do not judge the pod and say so in a note. When no usage record of a node
holds a value, a second note says that GPU use on that node was not checked at
all. The note alone does not change the exit code. In `correlate`, XLR-001,
XLR-002 and XLR-005 are `degraded` when such a pod talks to a listed pool and
its utilization was never measured, or not for 30 minutes in total. XLR-003 can
rate a transfer of such a pod one step lower, as an idle GPU that was not
measured does not count, and says so on the finding. `anomaly` has no pool
lists. A recording made by an older agent still holds the zeros as values,
and nothing in it shows that they are not measured.

#### Values per pod on a shared GPU

On the same A100 with time slicing, each pod got its own values only with all of
this on the exporter:

- `KUBERNETES_VIRTUAL_GPUS=true`
- `DCGM_EXPORTER_KUBERNETES_ENABLE_POD_UID=true`
- `hostPID: true`
- a service account that may list pods

With one pod busy it read 1 and the idle one 0. With both busy they read 0.47
and 0.54, and the line without a pod had the whole GPU. With the first two
settings and no `hostPID`, both pods still read 0. This was not measured with
MPS. It costs something: `hostPID` lets the exporter see every process on the
node, and it can list the pods of the cluster. The GPU Operator's own exporter
pod has no service account token, so setting the two variables there is not
enough. A changed operator setup was not tried.

`DCGM_FI_PROF_GR_ENGINE_UTIL_RATIO` showed the whole GPU's value for both pods
in every setting. The agent does not read it, and it must not be read as a
pod's own use.

A load can also stand under the wrong pod. Where process records show other pods
with a GPU request on the same GPU, a `correlate` finding from GPU usage names
them and says that the value alone does not show which pod computed. Being
named there is no sign against a pod. In `anomaly` only ANM-001 does this. Without the `hostPID` agent they are not known and
nothing is said.

## Slurm nodes

On a node without Kubernetes, pass `--slurm-node` with `--kube off` and
`--dcgm-url`. No GPU sample has a pod label there, so without the flag nothing
about GPU use is written. With it each GPU is written as a `gpu_usage` record
with `noPod`, plus the device number from the driver. The flag is refused with
a pod source, and without `--dcgm-url`. An idle GPU on a Kubernetes node has no pod either, which is why
the agent does not decide this by itself.

The record names no job or user. `gpuwarden correlate` works that out from the
job cgroup of the processes that hold the GPU, so run the agent with
`--host-pid` as well, see [CORRELATE.md](CORRELATE.md#rules). The flag is new.
It was tried with recorded and made-up exporter output, and for a few minutes on
two Slurm 25.11.9 nodes with an A100 each. There, a job's load stayed in the
exporter's answer for up to 27 s after the job ended, at its default interval of
30 s. That is one measurement on one node.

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
- Some ways of holding a device, listed under
  [No unreadable process is not a complete view](#no-unreadable-process-is-not-a-complete-view).

## Privacy

Records hold names and numbers: node, namespace, pod name, pod UID, container
name, GPU index and UUID, PID, device file names, memory and utilization, and
how many processes of a pod could not be read. The
agent reads, for processes that hold a GPU device, the short process name
(`/proc/<pid>/comm`) and the executable path (the `/proc/<pid>/exe` link), so
that host processes can be allowlisted. It also records their user ID and mount
namespace as numbers, never a user name. The user ID is as the agent's user
namespace shows it, and on a Slurm node it can point to one person, so give
records with it the same care as the job accounting. It does not read command lines,
environment variables, file contents, network traffic, logs or workload data. Pod names and namespaces can still say
something about a tenant's project, so treat the output as internal. It is
not anonymized. Retention is up to whatever collects stdout or the file.

## Anomaly model

No machine learning, no randomness. The same file gives the same findings.
Two further IDs are not about misuse: [idle GPUs](#idle-gpus-anm-008) and
[driver faults](#driver-faults-anm-009).

Rules (severity high, score 90 to 100, except ANM-006 and ANM-007), ANM-001,
ANM-002, ANM-005 and ANM-007 only evaluated when the round has a pod inventory for the node:

| ID | Fires when |
|---|---|
| ANM-001 | a pod that requests no GPU has GPU memory or utilization attributed to it |
| ANM-002 | a process in a pod that requests no GPU holds `/dev/nvidia*` open |
| ANM-006 | a process holds an NVIDIA device but its pod UID is not in the node's inventory (static pod, pod created after the inventory read, forged cgroup): medium, "GPU device held by a process in an unknown pod (uid ...)". A process whose cgroup names a pod where no kubelet puts pods: medium, and the reason says it was not judged. A process outside any `kubepods` cgroup is a host process: low, unless its comm or exe is in `--host-allow` |
| ANM-007 | a pod that requests no GPU uses one (memory, utilization, or a process holding `/dev/nvidia*`), and it has DRA claims that may or may not give it one: medium, "may or may not be backed by a GPU claim". The agent reads claims through `resource.k8s.io` and counts one as a GPU request only when a container of the pod has started (the kubelet prepares claims first), a container takes the claim, and the allocation in the claim's status shows a `gpu.nvidia.com` device for what it takes. This also holds for the claim behind a DRA-backed extended resource (`status.extendedResourceClaimStatus`). Unresolved are a claim or made claim that cannot be read, one that could give a GPU and has no allocation, a GPU no container takes, and everything without that API or the RBAC for it. A pod that has not started counts no GPU request, of any kind, and is not unresolved, except in a round that attributes GPU use to it. A claim that cannot give a GPU, or whose allocation holds no NVIDIA device, is not a request and not unresolved: ANM-001 applies. A GPU claim is also unresolved when its allocation is not tied to this node by name (devices of another node, of several nodes or of any node), or when it was created after the pod was scheduled or is another object than the one seen before. When a claim of a running pod is missing from the claim list, or is another object than before, in two rounds in a row, it was removed or replaced by hand (a claim in use has a finalizer). It then gives the pod nothing, `lostClaims` counts it, and ANM-001 and ANM-002 say so. The agent reads each claim and template by its name, taking the namespaces in turn, for at most 4000 objects and 4 MiB of data it keeps in a round. It reads lists in pages of 100 and skips an object over 4 MiB while it reads it. All requests of a round share 30 seconds, and what was read by then is used. An answer without a list of items is an error. A round whose pod list was cut short or could not be read proves nothing about a pod that is not in it: `anomaly` and `correlate` judge such a pod with what the nearest complete round of the node says, and when none lists it they make no finding, say so in a note, and report the rules as run over part of the data. All pods of a node share the budget for the pod list, 8 MiB of what is kept. It holds about 256 pods of the largest size, 32 KiB each; pods past it are recorded as not reached and the round is partial. A claim too large to keep is left out alone, as is a pod, which then keeps only its name and owner and counts one unresolved claim. The pod record says what was not read (`podNotRead`, `largeClaims`, `unreadClaims`), the ANM-007 finding names it and says that the severity can be lower than it should be, and `anomaly` names each object that was too large in a note. When something isn't read for one of these reasons, or for another one than a missing API or RBAC, the agent logs why and writes a `source_state` record for `kube`. The same record with the state `error` is written when the pods can't be listed. `anomaly` then says so in a note, its `--ocsf` output and the metrics report ANM-001, ANM-002 and ANM-007 as run over part of the data, and XLR-040 of `correlate` reports a gap when it lasts |
| ANM-005 | a namespace has GPU usage on a node where it has no pod with a GPU request, and the usage is attributed to a pod that is not on the node's pod list |

Limits of the claim checks:

- Before the second round without the claim, the finding is ANM-007. An agent
  run with `--once` keeps nothing between rounds, so it stays at ANM-007. After
  a restart the agent sees a claim that is missing, but not one that was
  replaced before it could see the first: that one stays unresolved.
- A claim for devices that a driver publishes for several nodes, or for all of
  them, is always unresolved.
- A claim is compared with the time its pod was scheduled. Both times come
  from the API server. With several API servers whose clocks differ, a healthy
  pod can give ANM-007. A pod with `nodeName` has no scheduler: its time comes
  from the node's clock.
- Times have whole seconds, and a claim made in the same second counts. A claim
  swapped within that second is only seen by an agent that saw the first one.
- A pod with `nodeName` can start before its claim exists. Its claim is then
  unresolved.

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
- Platform pods that hold the device. A device plugin and a metrics exporter
  hold `/dev/nvidia*` as part of their work and request no GPU, so ANM-002
  reports them. This was seen with `nvidia-device-plugin-daemonset-*` and
  `nvidia-dcgm-exporter-*` of GPU Operator v26.7.3. A recording cannot prove
  which pods are yours: whoever creates a pod chooses its namespace (if allowed
  to create one), name and owner. So nothing is recognized by itself. Declare
  the namespace, with the same meaning as for `scan`:

  ```
  gpuwarden anomaly --in telemetry.jsonl --platform-namespaces gpu-operator
  ```

  A pod in a declared namespace is then named in a note and gets no ANM-002,
  but only when every record of it says that a DaemonSet owns it. The JSON
  output has all of them: `declaredPlatformPods` at the top for `anomaly`, and
  in the XLR-001 entry of `rules` for `correlate`. ANM-001 (with its exemption
  above), ANM-005, ANM-006, ANM-007 and the baselines run as before. Other pods
  in that namespace are still reported, and so is a pod with a record that has
  no `ownerKind`.
  Name only namespaces that tenants cannot create pods in: whoever can create a
  DaemonSet there can hold a GPU without this finding. Without the option, the
  text of an ANM-002 finding for a pod that looks like one of these names the
  option. `gpuwarden correlate` takes the same option for XLR-001. It is not
  read from a scan config file or profile.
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

## Idle GPUs (ANM-008)

A pod that requests a GPU and leaves it idle is reported as waste, at low
severity. It is not a security finding.

A round counts for a pod only when the node's inventory lists the pod with a
GPU request and DCGM gives samples for it. The pod is busy in that round when
any of its rows has a utilization of `--idle-util` percent (default 1) or
more. It is idle when every row has a value below that, and the rows cover as
many GPUs as the pod requests. Anything else is **not judged**: it is neither
idle nor busy.

The reason tells of the whole idle stretch, so it grows while the pod stays
idle, and there is one finding per pod name. A stretch ends when more than 5
percent of the last `--idle-after` was busy. With several stretches the reason
tells of the longest.

The finding needs `--idle-after` (default 1h) of judged time, of which at most
5 percent may be busy, so that a short burst now and then does not hide an idle
GPU. Only the time between two judged rounds in a row, at most 5 minutes
apart, is counted. Missing time is left out and does not start the hour again,
so the hour can be spread over a longer period. The reason says which.

Pods that held GPUs for `--idle-after` or longer without enough samples are
named in a note, and ANM-008 is then reported as run over part of the data, or
as not run, also in `--metrics`. A recording shorter than `--idle-after`
cannot judge anything, so ANM-008 counts as not evaluated.

Time that was not judged is also added up per pod name. It is reported when it
is more than 5 minutes and more than 5 percent of the time the name was held,
even after a pod of that name was judged once: rounds too far apart, rounds
without samples or without the inventory, and pods recreated before
`--idle-after`. A negative utilization counts as no sample.

Two more cases are named in notes of their own, and ANM-008 does not count as
fully evaluated for them: pods whose rounds are more than 5 minutes apart, and
pods that were idle but were created again under the same name each time before
one of them had held its GPUs for `--idle-after`.

Limits:

- A pod that is deleted and created again is a new pod and starts from zero.
  Under the same name it is named in a note, under a new name it is not.
- A workload can keep a GPU looking busy with a small kernel. Utilization says
  that a kernel ran, not that it did useful work. The DCGM value is a sample,
  so very short work can be missed.
- On a GPU shared by time slicing or MPS the value is that of the whole GPU,
  and the exporter may name only one of the pods.
- A pod with more GPU requests than GPUs DCGM shows, which is the case for
  several replicas of one shared GPU or MIG instances of one GPU, is not
  judged. DCGM does not serve utilization for MIG instances under the names
  the agent reads, as far as we know; this was not tested.
- Slurm jobs outside pods are not judged.

## Driver faults (ANM-009)

The agent records the last Xid code DCGM holds for each GPU
([`gpu_xid`](telemetry-schema.md#gpu_xid-source-dcgm)). ANM-009 reports a
code other than 0 that the GPU did not show before. When rows of one GPU differ
in a round, each code counts. With several pods it makes one finding for each,
every one naming all of them. None of them is blamed: an Xid can come from a
program, from the driver or from the hardware
([Xid errors](https://docs.nvidia.com/deploy/xid-errors/)).

The fault is dated, and the severity is medium, only when the node's round
before, at most 5 minutes earlier, says which codes there were: it has a
`source_state` record for `dcgm` or a `gpu_xid` record. The finding then names
the pods that held the GPU in either of the two rounds.

In every other case the severity is low and the reason says why: a gap without
Xid data (with its length), an agent that was upgraded during the recording, or
a code that was there when the recording first showed the GPU. The finding
names the pods of the round that showed the code and, separately, the last
known holders before it. It is also low when the same code was gone and came
back.

An exporter that starts to serve the field in the middle of a recording cannot
be told from a first fault: before and after look the same as on a GPU that
never had one.

On MIG, each GPU instance and compute instance has its own value. `gpu_usage`
records name no instance, so when a pod that held the GPU in the round before
is gone and was on no known instance, every pod that held any part of that GPU
is named, and the finding says that the instance is unknown.

What the value can't tell. DCGM writes the field only when the driver sends an
Xid event
([DcgmCacheManager.cpp at v4.5.3](https://github.com/NVIDIA/DCGM/blob/v4.5.3/dcgmlib/src/DcgmCacheManager.cpp),
[field 230](https://github.com/NVIDIA/go-dcgm/blob/main/pkg/dcgm/dcgm_fields.h):
"The value is the specific XID error"), and then keeps it:

- The same code again looks like no new fault. A second Xid 31 is not seen.
  When the code is still there after more than 5 minutes without Xid data, the
  finding says so.
- Of several faults between two rounds only the last code is seen.
- The time of the fault is not known, only the round that first showed it.
- A pod that started and ended between two rounds is not named. One that ended
  earlier than the round before is not either.
- A restart of the exporter forgets the value.
- The exporter asks DCGM to keep samples for 600 seconds
  ([const.go at 4.8.4](https://github.com/NVIDIA/dcgm-exporter/blob/4.8.4/internal/pkg/devicewatcher/const.go)).
  A value may go away after that. One that comes back with the same code may be
  the old fault or a new one, and is reported as such, at low severity.
- The exporter labels a shared GPU with one pod, unless it runs with
  `KUBERNETES_VIRTUAL_GPUS=true`, where it writes one row per pod
  ([kubernetes.go at 4.8.4](https://github.com/NVIDIA/dcgm-exporter/blob/4.8.4/internal/pkg/transformation/kubernetes.go)).
  The usage values of those rows can be 0
  ([zeros that are not a measurement](#zeros-that-are-not-a-measurement)).

DCGM has no value for a GPU until its first fault, and the exporter then serves
nothing for it. This was seen in one run on one A100 (GPU Operator v26.7.3,
driver 580.196.07): no `gpu_xid` record in any round before the fault, then
Xid 31 in every round after it, with the pod's name on the row. So on a healthy
cluster ANM-009 is not evaluated, with the reason in the notes, in the JSON
field `notEvaluated` and in `gpuwarden_rule_not_evaluated`. That does not mean
that there was no fault: an exporter whose metric list lacks the field looks
the same. Because this is the normal state, ANM-009 alone does not set
`gpuwarden_run_complete` to 0.

ANM-009 is only partly evaluated when a GPU node has no DCGM data for some
rounds, or none at all.

Not confirmed on real hardware: how long a value stays, and MIG.

`--ignore-namespaces` also applies to ANM-008 and ANM-009.

## Running it

There is one image for the whole tool. The release workflow pushes
`ghcr.io/<owner>/gpuwarden:<tag>`, and the manifests name
`ghcr.io/gustcol/gpuwarden:v0.7.0`. Its entrypoint is `gpuwarden`, so the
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
root, `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE` only, SELinux type `spc_t`,
and relabels the namespace `privileged`. Delete the default DaemonSet first so
a node does not run two agents.

The risk is large. Weigh it before you turn this on.

- `CAP_DAC_READ_SEARCH` lets the pod read any file it can reach, whatever the
  file's permissions. The runtime's default seccomp profile also allows
  `open_by_handle_at` with this capability
  ([containerd](https://github.com/containerd/containerd/blob/v2.1.4/contrib/seccomp/seccomp_default.go)).
- `CAP_SYS_PTRACE` lets it read the memory of, and attach to, the processes it
  may inspect.

The code only reads under `/proc`, but the pod's power is larger than the
code's use of it. No hostPath mount is needed.

#### Nodes with AppArmor

The default profile of
[containerd](https://github.com/containerd/containerd/blob/v2.1.4/contrib/apparmor/template.go)
and of Docker lets a process inspect only processes under the same profile. So
on a node with AppArmor, both capabilities are not enough: host processes, and
pods under another profile or none, privileged ones included, cannot be read.
The agent records them, and the view is reported as incomplete. In one test on
a node with containerd's profile, 2344 of 5449 processes stayed unreadable, and
0 with no profile.

You can run the agent without a profile: uncomment the `appArmorProfile` block
in the manifest, or set the chart value `agent.appArmorUnconfined=true`
(Kubernetes 1.30 or later). **With `Unconfined` the agent can attach to host
processes and read their files, so a compromised agent is a compromised node.**
It is off unless you turn it on. Seccomp `RuntimeDefault` stays on either way
and did not get in the way.

The variant was checked on a kind cluster with Kubernetes 1.35, without a GPU
and without AppArmor. The match with a real GPU was not repeated.

OpenShift: apply `deploy/agent/optional/openshift-scc.yaml` as a cluster
admin. It creates a narrow SCC `gpuwarden-agent-hostpid` (host PID, RunAsAny,
`DAC_READ_SEARCH` and `SYS_PTRACE`, no privileged, no host network, IPC or paths) bound to the
`gpuwarden-agent` service account. The SELinux part (`spc_t`) is a best guess
from how container_t policy works and has not been tried on a cluster, so
check `oc get events -n gpuwarden-system` and the AVC log if the agent reports
many unreadable processes. The variant with `DAC_READ_SEARCH` has not been applied
to an OpenShift cluster.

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

The ClusterRole also has `get` on `nodes`, unless you
[take it away](#what-it-sees). RBAC cannot limit that to the agent's own node, so
the token can read any Node object by name: its labels, addresses, capacity and
the images on it. It can't list nodes or change them.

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
`gpuwarden_agent_proc_scan_seconds`,
`gpuwarden_agent_proc_budget_skipped_processes`,
`gpuwarden_agent_proc_unreadable_processes`.

## Not done yet

- Streaming the model (it runs offline over a file only).
- A long run on real work. On two k3s nodes with an A100 each, the records
  matched four short test jobs ([GPU-LAB.md](GPU-LAB.md#what-ran-on-two-nodes)),
  which says nothing about the thresholds.
- A way to ship records off the node besides the log pipeline.
- Alert routing is up to your Alertmanager. The example rules have fired on scan
  results in a lab cluster ([INTEGRATIONS.md](INTEGRATIONS.md#prometheus-output)),
  but not on `anomaly --metrics`.
- An option for `anomaly` to exit 3 when its view of the host is incomplete.
