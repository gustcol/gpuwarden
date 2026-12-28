# Event schema (version 1)

Collectors write events and rules read them. The format is JSON lines: one
JSON object per line, UTF-8, like the [telemetry format](telemetry-schema.md).
The machine readable schema is [events.schema.json](events.schema.json), and
the Go types are in `pkg/events`.

`gpuwarden events` writes `job`, `login` and `proc` events from saved files
([Saved records](#saved-records)), `rdma_counter`, `rdma_resource` and
`heartbeat` events with `--from rdma`
([RDMA records](CORRELATE.md#rdma-records)), and `usage` and `flow` events with
`--from node` ([node records](CORRELATE.md#node-records)). The agent puts the
`heartbeat` payload in its
[telemetry records](telemetry-schema.md#heartbeat-source-agent), with a `runId`
that is new each time the agent starts. Nothing writes the other kinds yet.
[XLR-007](CORRELATE.md#stolen-accounts-xlr-007) reads `job` and `login` events,
and no rule reads `proc` events yet. The examples below are made up.

`gpuwarden correlate --events` reads `usage` and `flow` events. In both, `time`
is the end of the window of `windowSeconds`. In a `flow` event, `bytes` is what
the source sent to the destination and `bytesReceived` what came back. A count
that is left out is unknown, not 0. A `usage` or `flow` event of source `cgroup`
or `ss` that has no `pod`, `podUid` or `jobId` is of a pod that cannot be named
(a static pod).

## Common fields

| Field | Type | Notes |
|---|---|---|
| `schemaVersion` | string | `"1"`, required |
| `kind` | string | required, names the payload |
| `source` | string | required: `sacct`, `kube`, `kube_audit`, `sshd`, `hubble`, `cadvisor`, `cgroup`, `ss`, `tetragon`, `proc`, `auditd`, `rdma_sysfs`, `rdma_tool`, `agent` |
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
| `proc` | `proc` | a process, at its start. `end` is when it exited, if the source says so |
| `rdma_counter` | `rdmaCounter` | one cumulative RDMA counter |
| `rdma_resource` | `rdmaResource` | one RDMA resource and its owner |
| `heartbeat` | `heartbeat` | one per agent collection round |
| `usage` | `usage` | CPU use of a pod or job over a window |

The payload fields and their values are listed in the schema.

An `rdma_resource` may carry `cgroup` (`kubepods`, `slurm`, `host` or `unjudged`) and `exe`
for its process, with the pod in `podUid` or the job in `jobId`. A resource with
`kernel` set belongs to the kernel. One with neither `kernel` nor a `pid` has an
unknown owner.

Command lines, environment variables and file contents are never stored. Job
names, pod names, process names and `declaredType` come from tenants: treat
them as untrusted.

## Saved records

`gpuwarden events --from <source>` reads saved files and writes events. It
contacts nothing. It keeps no command line, environment variable or
annotation.

`--from rdma` is the exception: it runs on the node and reads its `/sys` and
`/proc` besides the saved files ([RDMA records](CORRELATE.md#rdma-records)).

```bash
gpuwarden events --from sacct --in sacct.txt --out jobs.jsonl
kubectl get pods,jobs -A -o json > objects.json
gpuwarden events --from kube --in objects.json --audit audit.log --out jobs.jsonl
journalctl -o json --all SYSLOG_IDENTIFIER=sshd SYSLOG_IDENTIFIER=sshd-session > ssh.jsonl
gpuwarden events --from sshd-journal --in ssh.jsonl --out logins.jsonl
gpuwarden events --from sshd-log --in /var/log/secure --log-year 2026 --out logins.jsonl
TZ=UTC0 LC_ALL=C ps -e -ww -o pid=,ppid=,uid=,lstart=,cgroup= > ps.txt
scontrol listpids > listpids.txt
gpuwarden events --from ps --node gpu01 --in ps.txt --listpids listpids.txt --out procs.jsonl
gpuwarden events --from auditd --node gpu01 --in audit.log --out procs.jsonl
gpuwarden events --from tetragon --in tetragon.log --out procs.jsonl
```

The exit code is 3 when something could not be read, is cut, or contradicts
itself, and the summary says what and how often. A last line without a line
break is read only where it can be proven whole: a JSON line that parses, a
`listpids` row with all its fields, and a `sacct` row that
[`correlate` also takes](CORRELATE.md#a-cut-sacct-file). In the
other cases it may be cut off, so it is not read and is counted; add the line
break if the file is complete. A record that is there twice, as when a file is
given twice, is read once and noted. A record with a time that cannot be used is
counted and the rest is written.

**Jobs from `sacct`.** Read like `correlate --sacct`. The job name is left
out. Jobs that never started, such as pending ones, are not written; the
summary counts them. `gpus` is -1 when `sacct` did not say.

**Logins from the audit log.** Each create request of a pod or job with
`sourceIPs` also gives a login event of its user (`kube-apiserver`, source
`kube_audit`), from the last address listed, one per user, address and hour.
The controllers and nodes of the cluster are left out.

**Pods and Jobs.** `gpus` adds up the containers and sidecars, as the
scheduler does. The API objects do not say who created them. That comes from
the
[audit log](https://kubernetes.io/docs/reference/config-api/apiserver-audit.v1/):
`user` is the user the API server authenticated for the create request, and
`job.asUser` the user it impersonated, if any. Annotations are never read. A
record is matched by uid, or, at audit level `Metadata`, by name and creation
time. When none or two different requests fit, `user` stays empty. A create of
a generated name has no name at level `Metadata`: it is not matched, and when
it is the only one that fits a saved object it is not written a second time. A
dry run is a request whose decoded query has the key `dryRun`. Records are
dropped as repeats only when the whole line is the same, because a client
chooses the audit id. A pod made by a controller has the controller as `user`.
Whoever creates a pod writes its owner references, so a pod gets the `jobId`
of a Job only when that `batch/v1` Job is known in the same namespace and the
audit log shows that the job controller made the pod. Otherwise the `jobId` is
the pod's own. That is an error (exit 3) when the audit log contradicts the
owner, and a note when there is no create record for the pod at all. So linking
a pod to its Job needs the audit log to hold the response object, or a pod name
in the record: at level `Metadata` a pod that the job controller made with
`generateName` never gets its Job's `jobId`. A Job made
by a CronJob has the CronJob controller. `gpus` is -1 for DRA claims, whose
devices are not in the pod. That is noted and does not make the output
incomplete. A quantity that cannot be read gives -1 too, and exit 3. A create that is in the audit log but not in the
saved objects, such as a deleted pod, is written with `source` `kube_audit` and
`gpus` -1, and noted.

A live cluster always has objects older than its audit log. An object created
before the first record of the given logs has no `user`, which means its
creator is not known, and the summary notes how many. An object created after
that without a create record is counted and ends in exit 3.

**SSH logins.** Only accepted logins are read. A user chooses the name of a
failed login, so the whole message has to be one that sshd writes for an
accepted one, from its first word. Any local user can also write a message
under the name sshd. From the journal, an entry counts only when the fields
journald sets itself show root, `sshd` and an ssh unit of the host, so an sshd
in a container or one started by hand is left out and counted. A syslog text
file does not keep who wrote a line: every login from `sshd-log` has
`"unverified": true`, and a rule must not trust one to show that a source is
known. Traditional time stamps need `--log-year` (the year of the first line)
and `--log-tz`. The year is taken as given: it is not compared with
the times of the files. Give rotated files oldest first. A time that goes back by 300 days or more
starts the next year. A step back of two days to 300 days is not judged, also
when it crosses New Year backwards: up to 60 days only that line, and beyond it
every later line. A new year that starts with the next file is used only when
the files' own modification times prove their order: the file before was last
written when its last line says, and the next one later. Rotation keeps those
times; copy with `cp -p` or `rsync -t`. Without that the lines of the new year
are not judged. The other way is to join them, oldest first
(`cat auth.log.1 auth.log > joined.log`): within one file the order is that of
its lines, so a new year there ends in exit 0. What is left: a host that was quiet for a year or more, a gap
of about ten months that reads as a step back, and files given newest first
whose times do not prove anything, when their months happen to run forward.
A login that would be in the future is not read. A user name with a space is not read.

**Processes.** `ps` gives the processes that ran at that moment, not the ones
that came and went. The job comes from the cgroup, or from `listpids` saved at
the same moment. A job that only `listpids` names, for a process whose cgroup
is not a Slurm one, is written and counted. A pod is told only from a cgroup
where the kubelet makes them. On cgroup v1 `ps` joins several paths with
commas, which cannot be split safely, so only `listpids` names the job there. The job id is
the raw Slurm id, which for array tasks and heterogeneous jobs is not the form
`sacct` prints. `auditd` needs an audit rule for `execve`, gives every start
with its program path, and names no job. Its `EXECVE` and `PROCTITLE` records,
which hold command lines, are not read. A record that names another node than
`--node` is not read. One object file holds at most 1,000,000 objects of at
most 8 MiB each.

**Processes from Tetragon.** Take the JSON export of every node: the file
`/var/log/tetragon/tetragon.log` and its rotated copies, or
`kubectl logs -n kube-system <tetragon pod> -c export-stdout`
([Tetragon events](https://tetragon.io/docs/concepts/events/)). Each
`process_exec` and `process_exit` becomes one `proc` event for the process,
with its start time, and `end` when the exit is in the input. An exit whose
start is not there is written from what the exit says. Two events that give one
`exec_id` another program, user, start time or pod, two different exits, and an
exit before the start give exit 3. Where two events disagree, neither wins and
the process is left out. An exact repeat, as from overlapping rotated files, is
read once. The arguments, working
directory, environment variables and pod labels are not read. No job is named.

By default Tetragon does not export the processes of the host or of
`kube-system`, and it keeps 5 rotated files of 10 MB. Nothing in the file says
what was filtered or rotated away. Events Tetragon reports as dropped or
throttled, cut lines, lines from another tool, a container whose pod Tetragon
did not name and a program path it did not get all give exit 3. Other Tetragon
events, such as kprobes, are not read and only noted.

What has run: the journal reader and the `ps` reader on one Linux host without
Slurm (procps-ng 4.0.4), and the Tetragon reader on the export of a kind
cluster with Tetragon 1.8.0. The other readers have only run on made-up files.
None of them has run on a Slurm node, a Kubernetes audit log or an auditd log.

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
{"schemaVersion":"1","kind":"heartbeat","source":"agent","time":"2026-03-01T12:02:15Z","node":"node-1","heartbeat":{"seq":7,"runId":"3f1a9c0d5b2e4a71","intervalSeconds":15,"agentVersion":"0.5.0-dev","configHash":"9f2c","sources":{"dcgm":"ok","proc":"off"}}}
{"schemaVersion":"1","kind":"usage","source":"cgroup","time":"2026-03-01T12:03:00Z","node":"node-1","jobId":"slurm:1001","usage":{"cpuCores":3.5,"cpuLimitCores":8,"windowSeconds":60}}
```
