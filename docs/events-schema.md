# Event schema (version 1)

Collectors write events and rules read them. The format is JSON lines: one
JSON object per line, UTF-8, like the [telemetry format](telemetry-schema.md).
The machine readable schema is [events.schema.json](events.schema.json), and
the Go types are in `pkg/events`.

No collector writes this format yet. The examples below are made up.

## Common fields

| Field | Type | Notes |
|---|---|---|
| `schemaVersion` | string | `"1"`, required |
| `kind` | string | required, names the payload |
| `source` | string | required: `sacct`, `kube`, `kube_audit`, `sshd`, `hubble`, `cadvisor`, `cgroup`, `ss`, `tetragon`, `proc`, `rdma_sysfs`, `rdma_tool`, `agent` |
| `time` | string | required, RFC 3339, UTC |
| `node` | string | node name |
| `tenant`, `user`, `account` | string | join keys, left out when the source does not know them |
| `jobId` | string | `slurm:<job id>` as `sacct` prints it for the allocation (no step suffix), or `k8s:<uid>` of the controlling Job, else of the pod |
| `namespace`, `pod`, `podUid` | string | join keys |

Each event has exactly one payload object, the one that matches `kind`.

| `kind` | Payload field | What it is |
|---|---|---|
| `job` | `job` | a job or pod as the scheduler records it |
| `login` | `login` | an authenticated session |
| `flow` | `flow` | traffic summed over a window |
| `proc` | `proc` | a process start |
| `rdma_counter` | `rdmaCounter` | one cumulative RDMA counter |
| `rdma_resource` | `rdmaResource` | one RDMA resource and its owner |
| `heartbeat` | `heartbeat` | one per agent collection round |
| `usage` | `usage` | CPU use of a pod or job over a window |

The payload fields and their values are listed in the schema.

Command lines, environment variables and file contents are never stored. Job
names, pod names, process names and `declaredType` come from tenants: treat
them as untrusted.

## What a reader checks

`events.ReadAll` stops at the first bad line and names it. A line is bad when
it is not UTF-8 or not one JSON object, a field has the wrong type, the
`schemaVersion` or `kind` is unknown, `time` or `source` is missing, or the
payload does not match the kind. Blank lines are skipped.

Limits: 4 MiB per line, 1,000,000 events and 1 GiB per input.

The reader is more lenient than the schema in two ways, so a rule must not
assume either one:

- Unknown fields are ignored, so that a new optional field can be added
  without a new version. The schema describes what this version writes and
  does not allow them.
- A missing field inside a payload reads as empty or zero. Value sets (such as
  `job.state`) and numeric ranges are not checked.

## Findings

A rule returns `events.Finding` values. Their shape is `$defs/finding` in the
schema. `layers` and `evidence` are arrays, so a rule has to set an empty
slice and not leave them nil, which would be written as `null`.

## Examples

```json
{"schemaVersion":"1","kind":"job","source":"sacct","time":"2026-03-01T12:00:00Z","user":"user-a","account":"acct-a","jobId":"slurm:1001","job":{"state":"running","name":"train","partition":"gpu","start":"2026-03-01T11:59:00Z","nodes":["node-1"],"gpus":2}}
{"schemaVersion":"1","kind":"login","source":"sshd","time":"2026-03-01T11:50:00Z","node":"node-1","user":"user-a","login":{"service":"sshd","method":"publickey","outcome":"accepted","source":"192.0.2.10","sourceNet":"192.0.2.0/24"}}
{"schemaVersion":"1","kind":"flow","source":"hubble","time":"2026-03-01T12:01:00Z","node":"node-1","namespace":"tenant-a","pod":"job-0","flow":{"direction":"egress","proto":"tcp","dstIp":"198.51.100.5","dstPort":443,"dstClass":"public","verdict":"forwarded","connections":1,"windowSeconds":60}}
{"schemaVersion":"1","kind":"proc","source":"tetragon","time":"2026-03-01T12:01:05Z","node":"node-1","namespace":"tenant-a","pod":"job-0","proc":{"pid":4242,"ppid":4200,"uid":1000,"binary":"/usr/bin/python3","cgroup":"kubepods"}}
{"schemaVersion":"1","kind":"rdma_counter","source":"rdma_sysfs","time":"2026-03-01T12:02:00Z","node":"node-1","rdmaCounter":{"device":"mlx5_0","port":1,"group":"counters","name":"port_rcv_errors","value":0}}
{"schemaVersion":"1","kind":"rdma_resource","source":"rdma_tool","time":"2026-03-01T12:02:00Z","node":"node-1","rdmaResource":{"device":"mlx5_0","port":1,"type":"qp","id":"17","qpType":"RC","state":"RTS","pid":4242,"comm":"python3"}}
{"schemaVersion":"1","kind":"heartbeat","source":"agent","time":"2026-03-01T12:02:15Z","node":"node-1","heartbeat":{"seq":7,"agentVersion":"0.3.0-dev","configHash":"9f2c","sources":{"dcgm":"ok","proc":"off"}}}
{"schemaVersion":"1","kind":"usage","source":"cgroup","time":"2026-03-01T12:03:00Z","node":"node-1","jobId":"slurm:1001","usage":{"cpuCores":3.5,"cpuLimitCores":8,"windowSeconds":60}}
```
