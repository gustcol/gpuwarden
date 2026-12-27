# Telemetry schema (version 1)

`gpuwarden agent` writes JSON lines: one JSON object per line, UTF-8. The
machine readable schema is [telemetry.schema.json](telemetry.schema.json).
`gpuwarden anomaly` reads the same format. A reader must reject a
`schemaVersion` it does not know.

All records of one collection round on one node share `time` (UTC, whole
seconds) and `node`. The anomaly model uses that pair as the round.

## Common fields

| Field | Type | Notes |
|---|---|---|
| `schemaVersion` | string | `"1"` |
| `type` | string | `pod`, `gpu_usage`, `gpu_process`, `source_state`, `gpu_xid` or `heartbeat` |
| `source` | string | `kube`, `dcgm`, `proc` or `agent` |
| `time` | string | RFC 3339, UTC |
| `node` | string | node name (`--node`, `$NODE_NAME` or hostname) |
| `namespace`, `pod`, `podUid`, `container` | string | names only, see privacy in TELEMETRY.md |

## `pod` (source `kube`)

The pods scheduled on the node and how many NVIDIA devices each asks for.
This is the reference the anomaly rules compare usage against.

| Field | Type | Notes |
|---|---|---|
| `gpuRequest` | integer | sum over containers of their GPU resources (limit, else request), see [what counts](TELEMETRY.md#what-it-sees); an init container counts if it is larger than the sum. 0 is written explicitly, also for a pod none of whose containers has started, unless the same round attributes GPU use to it. |
| `lostClaims` | integer | number of DRA claims of the running pod that were removed or replaced ([when](TELEMETRY.md#anomaly-model)). Omitted when 0. Optional, older recordings lack it. |
| `unresolvedClaims` | integer | number of the pod's DRA claims that may or may not give it a GPU, so they are not counted in `gpuRequest` ([when](TELEMETRY.md#anomaly-model)). Omitted when 0. Optional, older recordings lack it. |
| `podNotRead` | string | `too large` or `not reached`: only the name and owner of the pod were read. `unresolvedClaims` is then 1, so that the pod is not taken for one without a GPU. Omitted otherwise. |
| `largeClaims` | string[] | `namespace/name` of the claims and templates of the pod that were too large to read. Omitted when empty. |
| `unreadClaims` | string[] | `namespace/name` of the claims and templates of the pod that were not reached in this round. Omitted when empty. |
| `ownerKind` | string | kind of the owner with `controller: true` (for example `DaemonSet`), `None` if there is none. Optional, older recordings lack it. |

## `gpu_usage` (source `dcgm`)

GPU use from the DCGM exporter: of a pod, or, on a Slurm node
(`gpuwarden agent --slurm-node`), of a GPU with no pod known.

| Field | Type | Notes |
|---|---|---|
| `gpu` | string | GPU index label of the exporter |
| `gpuUuid` | string | optional |
| `noPod` | boolean | no pod is known. `namespace` and `pod` are then absent. It says nothing about who used the GPU |
| `mig` | boolean | with `noPod`: the GPU is cut into MIG instances |
| `gpuMinors` | integer array | with `noPod`: the device number of the GPU, from the driver's `/proc/driver/nvidia/gpus/*/information`. Omitted when it cannot be read |
| `fbUsedMiB` | number | MiB, from `DCGM_FI_DEV_FB_USED_BYTES` (converted) or `DCGM_FI_DEV_FB_USED` |
| `gpuUtilPercent` | number | percent, 0 to 100, from `DCGM_FI_DEV_GPU_UTIL_RATIO` (times 100) or `DCGM_FI_DEV_GPU_UTIL` (both capped at 100) |
| `zeroUnknown` | boolean | the exporter gave 0 for a value it did not measure for this pod, so `fbUsedMiB`, `gpuUtilPercent` or both are left out and unknown ([when](TELEMETRY.md#zeros-that-are-not-a-measurement)) |

At least one of the two values is present. A missing value was not served, it
is not zero. See [DCGM metric names](TELEMETRY.md#dcgm-metric-names).

Without `--slurm-node`, samples without a pod label are not written, they are
counted in `gpuwarden_agent_dcgm_unattributed_samples`. With it they are
written with `noPod`, one record for each GPU.

## `gpu_xid` (source `dcgm`)

The last driver fault code (Xid) the DCGM exporter holds for a GPU. It is in
recordings made after 0.2.0, one record per GPU or MIG instance and pod label,
in every round in which the exporter serves a value for it. See
[driver faults](TELEMETRY.md#driver-faults-anm-009).

| Field | Type | Notes |
|---|---|---|
| `gpu`, `gpuUuid` | string | as in `gpu_usage` |
| `gpuInstance` | string | MIG GPU instance (`GPU_I_ID`), absent for a whole GPU |
| `gpuComputeInstance` | string | MIG compute instance (`GPU_CI_ID`), when the exporter writes it |
| `xid` | integer | the code, 0 for none. From `DCGM_FI_DEV_XID_ERRORS` (exporter up to 4.8.4) or `DCGM_FI_DEV_XID_ERROR` (from 4.9.0). A held value, not an event |
| `namespace`, `pod`, `podUid` | string | absent when the exporter labels the GPU with no pod |

A value that is not a whole number from 0 to 1048576 is dropped and counted in
`gpuwarden_agent_dcgm_invalid_samples`. The record is written also when the
scrape held no usage metric. No record means that the field was not read,
not that there was no fault.

## `gpu_process` (source `proc`, only with `--host-pid`)

A process that holds an NVIDIA device open. The device is recognized by its
device number (character device, major 195 or an NVIDIA major from
`/proc/devices`), not by its name.

| Field | Type | Notes |
|---|---|---|
| `pid` | integer | PID as seen in the agent's `/proc` |
| `devices` | string[] | fd link targets, and for a process in a pod, or on a Slurm node in a job, also mapped `/dev/nvidia*` paths, for example `/dev/nvidia0`, `/dev/nvidiactl`. The name can be anything. |
| `deviceMatch` | string | `device` (stat identified the device) or `path` (the `/dev/nvidia` prefix was used: stat failed, or the device was only mapped) |
| `cgroup` | string | `kubepods` or `host`, from the cgroup path |
| `comm`, `exe` | string | `/proc/<pid>/comm` and the `/proc/<pid>/exe` link target, optional |
| `exeVerified` | boolean | with `--slurm-node`, for a program under `/usr/bin` outside every pod and job: `true` when the running program is the file at `exe` as the node's root (`/proc/1/root`) sees it. A program that is not that file, such as one in a container, does not pass. Absent means it was not shown, never that it passed |
| `exeMismatch` | boolean | same processes: `true` when the file at `exe` was looked at and is not the running program, or is not there. With neither field it was not checked. No rule reads it yet |
| `slurmJob` | string | the Slurm job cgroup of the process: the job id of a `job_<id>` directory, or the SLUID (`s` and 13 characters) that names it from Slurm 26.05 on. Optional, only for processes outside pods |
| `gpuMinors` | integer[] | device numbers of the GPUs held, from `stat`, without `nvidiactl` (255) and `nvidia-modeset` (254). Optional, only for processes whose cgroup was read and is not a pod's; absent when `stat` failed and in older recordings |
| `capMinors` | integer[] | device numbers of the `nvidia-caps` devices held, from `stat`: 1 is the MIG configuration and 2 the monitor capability, higher ones belong to MIG instances. Same conditions as `gpuMinors` |
| `slurmStep` | string | only with `--slurm-node`: the step of the job cgroup, a number, `batch`, `extern` or `interactive`. Absent when the path names none |
| `slurmReason` | string | only with `--slurm-node`: the cgroup looks like Slurm's but no job can be told. `conflict` = two hierarchies name different jobs, `unknown-layout` = not a place where Slurm creates job cgroups |
| `processStartTime` | string | only with `--slurm-node`: when the process started, from `/proc/stat` and `/proc/<pid>/stat`, taking 100 clock ticks a second (amd64 and arm64) |
| `readTime` | string | only with `--slurm-node`: when the scan of this round began. On a `gpu_usage` record with `noPod`, when the exporter was asked |
| `uid` | integer | real user ID from `/proc/<pid>/status`, as the agent's user namespace shows it. A setuid program keeps the ID of who ran it. Optional: absent means not read, and 0 is root. Since 0.6.0 |
| `mountNs` | integer | number of the mount namespace, from the `/proc/<pid>/ns/mnt` link. Processes with different numbers can see different files at one path. Optional. Since 0.6.0 |
| `systemdUnit` | string | the service of the node's systemd, only when the cgroup is exactly `/system.slice/<name>.service`, see [below](#systemd-unit). Optional. Since 0.6.0 |
| `podUid`, `containerId` | string | parsed from `/proc/<pid>/cgroup`; empty for host processes and when the cgroup has no pod UID |
| `namespace`, `pod` | string | set when `podUid` matches a pod in the inventory |

See [User ID and mount namespace](#user-id-and-mount-namespace).

Command lines, environment and file contents are never read.

### User ID and mount namespace

Neither `uid` nor `mountNs` shows on its own that a process can be trusted.
Root in a container has `uid` 0 and can usually take any other number, so a
pod's `uid` never names a person or a service of the node. Any user who may make
user namespaces can also make a new mount namespace.

A `mountNs` equal to `hostMountNs` does not show that the process sees the
node's files, or that `exe` is the node's file at that path. A user who may make
user namespaces can change the root directory without a new mount namespace, or
start a program from a file opened in another one, and `exe` then shows the path
it had there. Do not trust `exe` because the two numbers are equal.

A round takes a moment. The agent reads the start time of each process when it
first reads it and again after the last field. If the process ended or its PID
was taken again in between, the record keeps the device, pod and job fields,
which keeps a pod's process from being reported as the host's, and leaves out
`comm`, `exe`, `uid`, `mountNs` and `systemdUnit`. `uid` is also left out when
it changed while the process was read. So a process that ends just before the
last read has no name or path in that round, and `--host-allow` can't match it
there.

The kernel gives the number of a namespace that is gone to a new one, so compare
numbers within one round only. XLR-001 reads `uid` to confirm NVIDIA's daemons;
no rule reads the mount namespace numbers. Records without these fields stay
valid.

`uid` is the number as the agent's user namespace shows it; an agent in a user
namespace of its own would report mapped numbers. No user or group name is
looked up. On a Slurm node the number can point to one person, so give records
with it the same care as the job accounting.

Reading a `/proc/<pid>/ns/` link needs ptrace access to the process, the
`PTRACE_MODE_READ_FSCREDS` check of
[ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html). `status`
needs none. The agent asks for nothing new: the default deployment has no
hostPID, no root and no capability, and writes none of this. The
[hostPID variant](TELEMETRY.md#hostpid-variant-opt-in) already runs as root with
`CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH`, and on SELinux nodes as `spc_t`.
With the default AppArmor profile of containerd or Docker the links of processes
under another profile cannot be read, PID 1 included. A field that cannot be
read is left out, without an error, and the process is not counted as
unreadable for it.

`hostMountNs` is left out without `--host-pid` and when the agent is in a PID
namespace of its own, where PID 1 is a container's first process. It is also
left out on a node that is itself a container, such as a kind node, and
under WSL 2, which runs a distribution in a PID namespace of its own. That
`hostMountNs` is written on a real node was checked on one lab node with an A100
(cgroup v2, systemd 255).

### systemd unit

`systemdUnit` is read from `/proc/<pid>/cgroup`, which the agent reads anyway,
on cgroup v2 and on the `name=systemd` hierarchy of v1. It needs no extra
right. Where it finds a unit it reads the file once more after the other
fields, and leaves the unit out if the process has ended or moved in between.
An ordinary user cannot put a process directly into a service of
`system.slice`, apart from the account a delegated service runs as. It is left
out for everything else: a cgroup below the service (a service with
`Delegate=` can make those), a sub slice such as that of a template instance,
`user.slice`, a scope, a pod, and a systemd inside a container. It is also
left out when PID 1 is not the node's init in `init.scope`, so in the same
places as `hostMountNs`. An agent in a cgroup namespace of its own inside
`system.slice` (started with `docker run`, say) records none either, since it
can't tell those paths from a container's. One run as a systemd service has no
such namespace and records them.

It was checked on one lab node with an A100 (cgroup v2, systemd 255):
`nvidia-persistenced` had its unit, and a user's process under the daemon's
name, a Slurm job and a `dcgm-exporter` container had none. The delegated sub
group, nested `system.slice`, template instance and scope cases were tried with
systemd 257 in a container. cgroup v1 was not tried.

A unit name is not proof of what the process is. A service keeps everything it
starts: a user's cron job sits in `cron.service`, and a login without
`pam_systemd` stays in `sshd.service`. On cgroup v1 the process of a Slurm job
can show `slurmd.service`, so look at `slurmJob` first. Only a daemon's own
unit says something, together with its `uid`, and XLR-001 reads the two
together ([which daemons count](CORRELATE.md#a-slurm-node-without-scontrol)).

The NVIDIA daemons and their units, as NVIDIA's own files name them (read
2026-12-27; a distribution can package them differently):

| Daemon | Unit | Runs as |
|---|---|---|
| `nvidia-persistenced` | [`nvidia-persistenced.service`](https://github.com/NVIDIA/nvidia-persistenced/blob/main/init/systemd/nvidia-persistenced.service.template) | the user the packager passes with `--user` |
| `nv-hostengine` (DCGM) | [`nvidia-dcgm.service`](https://github.com/NVIDIA/DCGM/blob/master/config-files/systemd/nvidia-dcgm.service.in), alias `dcgm.service` | started as root with `--service-account nvidia-dcgm` |
| `dcgm-exporter` | [`nvidia-dcgm-exporter.service`](https://github.com/NVIDIA/dcgm-exporter/blob/main/packaging/config-files/systemd/nvidia-dcgm-exporter.service) | root |
| MIG manager | [`nvidia-mig-manager.service`](https://github.com/NVIDIA/mig-parted/blob/main/deployments/systemd/nvidia-mig-manager.service), runs once | root |
| CDI refresh | [`nvidia-cdi-refresh.service`](https://github.com/NVIDIA/nvidia-container-toolkit/blob/main/deployments/systemd/nvidia-cdi-refresh.service), runs once | root |
| Fabric Manager | `nvidia-fabricmanager.service`, the name in the [HGX software guide](https://docs.nvidia.com/datacenter/tesla/hgx-software-guide/index.html); the unit file comes with the driver packages | not checked |

## `source_state` (source `proc`, `dcgm` or `kube`)

Says whether `/proc` was read in full in a round. Since 0.2.0; a recording
without any for `proc` was made by an older agent or without `--host-pid`.

With source `dcgm` there is only `ok`: the exporter was scraped and served GPU
usage, so a GPU the round does not name had no pod and no Xid value then. It is
written since `gpu_xid`, when the round has other records. ANM-009 dates a
fault only when the round before has this record or a `gpu_xid`. The fields below and
the rules on gaps are about `proc`.

| Field | Type | Notes |
|---|---|---|
| `state` | string | `ok` or `error`, as in the agent heartbeat of [events-schema.md](events-schema.md). A reader treats any other value than `ok` as not read |
| `unreadableProcesses` | integer | with `error`: processes whose open files were not all read, of the node, or of the pod when the record has a `podUid`, or of the job when it has a `slurmJob`. Absent when the whole scan failed |
| `slurmJob` | string | only on the per job records of a Slurm node |
| `unreadableJobsOmitted` | integer | on the record of the node: jobs with unread processes that got no record of their own, because a round has at most 256 |
| `hostMountNs` | integer | with `proc`, on the record of the node only: the number of the mount namespace of the node's PID 1, to compare with `mountNs` of the same round. Present only when PID 1 is in the kernel's first PID namespace and both of its `ns` links could be read, see [below](#user-id-and-mount-namespace). Since 0.6.0 |
| `podUid`, `namespace`, `pod` | string | only on the per pod records, from the cgroup of the unreadable processes; `namespace` and `pod` when the inventory knows the UID |

A round with a gap has one record without `podUid` and `slurmJob`, the total of
the node, and one per pod that has unreadable processes. With `--slurm-node`
there is also one per job. The pod and job counts are part of the
total, so do not add them up with it. A round without a gap has one `ok` record
when it has other records, and none otherwise. See
[TELEMETRY.md](TELEMETRY.md#when-processes-cannot-be-read).

With source `kube`, `podListCut` is true when the round does not have the whole
pod list: it was cut short or could not be read. With source `kube` and the state `partial`, the agent could not read every pod
of the node or every DRA claim its pods name, so pods may be missing or unresolved.
`anomaly` says so in a note. The state `error` says that the pods could not be listed. It reports ANM-001, ANM-002 and ANM-007 as run over part of the data in
`--ocsf` and the metrics.

## `heartbeat` (source `agent`)

One per round, after the other records, also when there is no other record. A
round cut off by a shutdown has none.
Its `heartbeat` object is the payload of the `heartbeat` event of
[events-schema.md](events-schema.md). Recordings of agents before 0.5.0 have
none.

| Field | Type | Notes |
|---|---|---|
| `seq` | integer | 1 for the first round of a run, then one more per round |
| `runId` | string | random, new each time the agent starts |
| `bootId` | string | the node kernel's boot id, omitted when it can't be read |
| `intervalSeconds` | number | the agent's `--interval` |
| `once` | boolean | the agent was started with `--once`; left out otherwise |
| `agentVersion` | string | |
| `configHash` | string | hash of the settings that change what the agent sees, see [what goes in](CORRELATE.md#agent-heartbeat-xlr-040) |
| `sources` | object | `kube`, `dcgm` and `proc`, each `ok` (all read), `partial` (answered, but not all was read), `error` (failed) or `off` |

The record is not signed. `gpuwarden anomaly` skips it.

## Example

```json
{"schemaVersion":"1","type":"pod","source":"kube","time":"2026-03-01T12:00:00Z","node":"gpu-1","namespace":"team-a","pod":"web-0","podUid":"6f1c...","gpuRequest":0}
{"schemaVersion":"1","type":"gpu_usage","source":"dcgm","time":"2026-03-01T12:00:00Z","node":"gpu-1","namespace":"team-a","pod":"web-0","container":"main","gpu":"0","fbUsedMiB":4096,"gpuUtilPercent":30}
{"schemaVersion":"1","type":"gpu_process","source":"proc","time":"2026-03-01T12:00:00Z","node":"gpu-1","namespace":"team-a","pod":"web-0","podUid":"6f1c...","pid":4242,"devices":["/dev/nvidia0","/dev/nvidiactl"]}
{"schemaVersion":"1","type":"source_state","source":"proc","time":"2026-03-01T12:00:00Z","node":"gpu-1","state":"error","unreadableProcesses":14}
{"schemaVersion":"1","type":"heartbeat","source":"agent","time":"2026-03-01T12:00:00Z","node":"gpu-1","heartbeat":{"seq":7,"runId":"3f1a9c0d5b2e4a71","intervalSeconds":15,"agentVersion":"0.5.0","configHash":"9f2c1b7a4e8d0c35","bootId":"0f9c2d4e-1111-2222-3333-444455556666","sources":{"dcgm":"ok","kube":"ok","proc":"partial"}}}
```

## Changes

Adding an optional field keeps version 1. Renaming, removing or changing the
meaning of a field bumps `schemaVersion`. A reader ignores fields it does not
know. A new record type, such as `source_state` or `gpu_xid`, keeps the
version too: the rules skip a type they do not know. The JSON schema file does not allow them, so validate a recording with
the schema of the release that wrote it, or a newer one. `slurmJob`,
`gpuMinors` and `capMinors` appear only on processes outside pods, so
recordings of pods alone still pass an older schema.
