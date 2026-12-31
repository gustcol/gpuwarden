# Cross-layer rules (`gpuwarden correlate`)

This is a first version. It has run on synthetic recordings and on one recording
of a small Slurm lab with real GPUs ([what ran](#what-ran-on-a-slurm-lab-with-gpus)).
No threshold in it was checked against a production cluster, and there is no
collector for network flows. `gpuwarden flows` converts NetObserv exports,
and it has run on those of a small lab cluster
([what ran](flows-schema.md#what-has-run)). Read the numbers below as a test
that the code does what the rules say. They are not evidence that it detects a real
attack. A [small Kubernetes lab](../lab/k8s-abuse/README.md) acts out four
cases and lists what each rule caught.

## What it is

`gpuwarden correlate` reads saved records from four layers, joins them, and
runs expert [rules](#rules) over the joined view. It is offline and read only: it
opens the files you name and contacts nothing. There is no machine learning,
no language model and no response action in it.

| Layer | Input | What it gives |
|---|---|---|
| scheduler | `--sacct`: saved `sacct` output. `--telemetry`: the `pod` records of `gpuwarden agent`. Optionally `--scontrol-jobs`, `--scontrol-pids` and `--slurm-metrics` ([a completeness check](#slurm-metrics)) | which job or pod held which node, for which tenant, from when to when. With `scontrol`, which GPUs a Slurm job was given ([below](#slurm-which-job-holds-which-gpu)) |
| gpu | `--telemetry`: `gpu_usage` records (DCGM) | GPU memory and utilization per pod and GPU |
| host | `--telemetry`: `gpu_process` records (`/proc`, needs `--host-pid`) | which process held an NVIDIA device, in which pod or on the host |
| network | `--flows`: flow records, [flows-schema.md](flows-schema.md). `--events`: connections of [node records](#node-records) | who exchanged how many bytes with whom |

`--events` also carries CPU use per pod and Slurm job. That is no layer of its
own: only XLR-030 reads it, and lists it as evidence of the host layer. Login
and job events are no layer either: only [XLR-007](#stolen-accounts-xlr-007)
reads them.

Every input is optional, but at least one is required. GPUWarden collects no
flow records itself. For the Network Observability operator,
`gpuwarden flows --from netobserv` converts an export
([NetObserv input](flows-schema.md#netobserv-input)), and
`gpuwarden flows --from hubble` converts a Cilium Hubble export into contacts,
which carry no byte counts ([Hubble input](flows-schema.md#hubble-input)). For
other sources you
have to write the small JSON lines format of
[flows-schema.md](flows-schema.md) yourself. The NetObserv path was tried on
exports of a lab cluster, and so was the Hubble path.

Flow records that are sampled, do not say whether they are, or come from a
partial conversion make every rule that reads the network layer (XLR-002 to
XLR-005) degraded. The rules run as usual: sampled byte counts are lower
bounds, so XLR-003 can miss a transfer, and XLR-005 can take a silence without
sampled traffic for an outage.

Save the `sacct` output with the export script,
`deploy/slurm/gpuwarden-sacct-export.sh`, one file per day. Such a file states
its own period ([how to set it up](GUIDE.md#the-sacct-file)). The report says
when each one was saved, since jobs that reached `slurmdbd` later are not in it:

```
gpuwarden correlate --telemetry agent.jsonl --sacct sacct-2026-03-02.txt --flows flows.jsonl \
  --platform-namespaces gpu-operator
gpuwarden correlate --telemetry node-a.jsonl --telemetry node-b.jsonl --format json \
  --platform-namespaces gpu-operator
gpuwarden correlate --telemetry agent.jsonl --flows flows.jsonl --json report.json --fail-on high \
  --platform-namespaces gpu-operator
```

On Kubernetes, name the namespace of the GPU Operator with
`--platform-namespaces`. Without it a healthy node can end in exit 3 with
XLR-005 findings on the tenants of a shared GPU, for example when the operator
runs in a namespace other than `gpu-operator` or `nvidia-gpu-operator`. Declare a namespace only if
tenants cannot create pods in it. When the option is missing and DaemonSet pods
hold GPU devices without requesting one, the report says so in a `hint` line at
its top (`hints` in the JSON). The hint changes no finding and no exit code.

By hand it is:

```
sacct -a -D -X -P -S 2026-03-02T06:00:00 -E 2026-03-02T18:00:00 \
  -o JobID,User,Account,Partition,State,Start,End,NodeList,AllocTRES,Cluster > sacct.txt
```

`-D` lists every record of a requeued job. Without it `sacct` shows only the
latest one, and the runs before it are gone. Run
`sacctmgr show runawayjobs` first, so that jobs that are gone do not show as
running.

GPUWarden does not call `sacct` itself. Every
input flag may be repeated, and each file is added to the others.

Do not ask for `JobName`. It is the one column a user chooses freely, no rule
reads it, and `sacct` escapes neither the delimiter nor a line break in it,
so a name could add a row that was never a job. The other columns are set by
Slurm or by the administrator (user, account and partition names, state,
times, node list, TRES).

### A cut sacct file

A file that was cut off can end in a row that still reads, with a smaller GPU
count. `sacct` ends every line with a line break, so a last line without one is
left out, the report names the file and is incomplete. Two kinds of row are
used all the same, because every column that is read was written to the end:

- with `--parsable` (every line ends with `|`), a row that ends with `|`;
- a row with all its delimiters when the last column is one that is not read,
  such as `Comment`.

Some editors and copy tools drop the final line break of a healthy `-P` file.
Add it back if you know the file is complete. A file cut exactly after a line
break cannot be told from a whole one. The export script can, because it writes
a row count and a checksum at the end.

A file that has a `JobName` column still loads, by header, but the scheduler
layer is then degraded and the run incomplete, with that reason. If the name
is the last column a `|` in it cannot shift the other fields, because a row
is split into exactly as many fields as the header has; in any other position
a row with too many fields is ambiguous and is left out and counted.

### A collection

Input files with the same content are read once, whatever they are called,
with a note that names both. This holds for every record file, not for
`--lists`, and not for `--sacct` files with a stated `--sacct-span`.

`--collection <run folder>` reads one run of [`gpuwarden collect`](COLLECT.md):
its flow, event and RDMA files, checked against the manifest. It may be repeated,
once for each run. A run given twice counts once; two folders with one run id
and different content are an error (exit 2). A source that failed or is partial, a file that is missing or
changed, a file the manifest does not name, a folder without a manifest, and a
gap between runs that state how often they happen each mark the layers
concerned, and the run is incomplete (exit 3) even if every rule could run.
What was read is still used. Each source gets a note with the runs it was read
in and the time its records cover.

Its event files are read as with `--events`: logins and jobs for XLR-007, and
node records for XLR-030 and the network layer. With a collection both rules
are always listed. XLR-007 needs an `sshd` source (read in full with no login
in it, it counts as evaluated) or logins from somewhere else, such as a
Kubernetes audit log. XLR-030 needs a `node` source. Without one the rule reads
`not evaluated: this collection has no login source` (or node source), and that
alone does not change the exit code. It was not checked.

Runs are compared per collector. A source that a collector had and then does
not have, also when it comes back later, marks the layers concerned as
degraded. A source that was added is only a note, `judged from <time> on`. A
collector that stops altogether shows as a gap, with `every` and only where
another collector ran later.

They are no scheduler layer, so
give `sacct` output with `--sacct` too for the rules that need one. When a
source of logins or jobs is missing, XLR-007 is degraded or not evaluated and
says why.

## How the layers are joined

Records are joined on:

- time: a job counts as holding its nodes from `--skew` before its start to
  `--skew` after its end (default 30s). Clocks of nodes, the scheduler and the
  flow collector differ, and a wrong join creates a false relationship, so
  when the skew makes two owners possible the rules take the reading that
  reports less.
- node: the `node` of a telemetry or flow record, and the expanded `NodeList`
  of a job. The names must be spelled the same in all three inputs.
- job or pod: namespace, pod name and pod UID for pods. A name that is used
  again with another UID is another pod with its own GPU request. A
  `gpu_process` record that carries only the pod UID from the cgroup path is
  joined to the pod with that UID. A record without a pod (a host process, a
  node-level flow) belongs to the Slurm jobs that hold its node at that time.
- process: PID, `comm` and `exe` of `gpu_process` records.
- GPU id: the GPU index of `gpu_usage` records. A record with no pod also
  carries the device number (`gpuMinors`), which is what joins it to processes.
  `sacct` does not say which
  GPU index a job got, so for Slurm jobs the join stops at the node, unless
  you add saved `scontrol` output (see below).
- endpoint: the `peer` fields of a flow. A cluster peer is resolved to a pod
  (`peerNamespace`, `peerPod`) or to the Slurm jobs on `peerNode`.

The tenant of a pod is its namespace. The tenant of a Slurm job is its
account, or its user when the account is empty.

**Collection interval.** Collect GPU usage every 3 minutes or more often.
XLR-002 needs 10 utilization values in 30 minutes. With a longer interval it is
`degraded` and the run exits 3 ([GPU miners](#gpu-miners)).

## Rules

Rule ids follow the scenarios of the threat catalogue the rules were written
against (S1 to S7).

| Rule | Scenario | Needs, or it is not evaluated | Also uses | What must be true |
|---|---|---|---|---|
| XLR-001 | S3 GPU use outside a job | scheduler, and gpu or host | the other of gpu and host | GPU usage or a GPU process in at least 3 rounds (`--min-rounds`) that maps to no allocation: a pod with no GPU request, a pod the inventory does not list at that time, or host processes, or usage that names no pod, on a node where no Slurm job with a GPU runs at that time, or, [without scontrol](#a-slurm-node-without-scontrol), a process in no job cgroup on a node that GPU jobs hold. Host processes are counted per node, whatever they are called |
| XLR-002 | S2 hidden mining | one of gpu, network, host | the other two | signals for one pod, or one Slurm job or GPU, whose time windows overlap. gpu: any stretch with utilization of 70% or more and a standard deviation of 2 points or less over 30 minutes. network: 8 or more flows of at most 1 MiB (for a flow sampled one in N, 1 MiB divided by N) to one outside peer at regular intervals (coefficient of variation of the gaps 0.25 or less, judged over any 8 flows in a row; peers in `--known-peers` are left out, and XLR-004 does not count a declared peer without a pod or node as unresolved). host: a process that took a GPU device more than 10 minutes after the pod's first GPU process and stayed 15 minutes or more, or whose name is on a short list of miner names. See [what XLR-002 sees of a GPU miner](#gpu-miners). Late processes are judged together, whatever they are called: their rounds must add up to 15 minutes within 30 |
| XLR-003 | S4 large data outflow | network | scheduler, gpu, host | 5 GiB or more (`--outflow-gib`) sent to outside the cluster by one pod or node within one hour. A flow record that covers more than an hour is spread evenly over its duration and counts in every window it overlaps, so long records that overlap add up. gpu: the pod holds GPUs and their mean utilization during the transfer is below 5%. host: the pod holds GPUs and no process of it held a GPU device during the transfer. scheduler: the source is a node no Slurm job held, or a pod the inventory does not list |
| XLR-004 | S5 traffic between unrelated tenants | scheduler, network | | a cluster flow whose two ends resolve to jobs or pods of different tenants, with no tenant in common and none of them in `--platform-tenants`. A job without account and user has no tenant and is not judged, and neither is a flow whose ends share a tenant only because several tenants hold one node |
| XLR-005 | S7 telemetry stopped or contradicting | agent telemetry | scheduler, gpu, network, host | silence: a node with a pod inventory reports nothing for more than 3 minutes and more than 4 collection intervals, while flow records that lie inside the silence show traffic to or from it (network) and its pods (same UID) or Slurm jobs are there before and after (scheduler). The recording ends with the last telemetry round or flow, whichever is later. Contradiction: for 5 rounds or more, utilization of 10% or more is attributed to a pod while the agent lists GPU processes on the node but none in that pod, or the other way round: a process of a pod that requests a GPU holds a GPU device while usage is written for other pods but not for it. A [shared GPU](#shared-gpus-and-xlr-005) is left out of this |
| XLR-030 | S2 CPU-only mining. Only with `--events` | CPU use records, scheduler, network | `--lists` | a pod or Slurm job used 90% of its CPU limit or more for 2 hours inside 6 hours (pauses do not reset this), held no GPU (no request or allocation, and no GPU process), and in that time either contacted a pool on your list (medium), or kept a connection to one outside address for an hour or longer that moved no more than 20 MiB an hour both ways (low). Without a known limit, a core or more for that long counts the same, only with one of those two connections, and pinned time too short by itself counts toward it. Busy CPUs alone are never reported |

XLR-030 judges a quiet connection on the records that have both byte counts. A
record with neither, such as a Hubble contact beside socket or NetObserv
records, takes nothing from a finding. The finding says how many records lack a
byte count, and the rule is degraded. A record with one count adds its bytes, as
it may show a transfer. It can also count the same bytes a second time and push
the connection over the limit: then there is no finding and the rule is
degraded. If the counted records alone do not last long enough, the connection
is not judged.

Flow records hold no source port, so records of two sources for one peer and
port that overlap in time may be one transfer seen twice, or two transfers.
A source is one input file, and socket polling is a source of its own. Records
do not name their producer, so join the files of one export that overlap in time
(split by node, replica or shard) into one before you pass them. XLR-030 adds
all records. When a connection is quiet only with overlapping sources
counted once (at each moment the source with the highest byte rate), the finding
stays, gives both numbers, and the rule is degraded. Records of one source are
always added. So are copies that were joined into one file, and copies whose
times do not overlap.

**GPU load on a Slurm node.** With `gpuwarden agent --slurm-node` the usage
records name no pod (`noPod`). XLR-002 judges a flat load in them for each GPU
over the whole recording, whoever held it, so short jobs one after another do
not hide it. Whose it was is decided for each flat stretch afterwards, from the
job cgroup of the processes that held the same device number in the same
round, which a tenant cannot change:

- One job is named when at least 90% of the samples have that job's processes
  and nothing unknown, and no other job was seen at all.
- When several jobs of one tenant held the GPU, the tenant is named and a note
  lists the jobs.
- Otherwise the finding names the node and GPU only, lists the jobs that were
  seen, and says why the owner could not be told. A round in which the agent
  could not read every process counts as unknown.

As for a pod, a GPU whose records are 30 minutes or more long but too far apart,
or too few, to judge 30 minutes of load degrades XLR-002. A collection interval
over 3 minutes does that.

Samples of a GPU cut into MIG instances are not judged. The `hpc_job` label of
dcgm-exporter is not read: it comes from a directory that the site's prolog and
epilog scripts write, and the agent cannot check who else can write there.

Training at full load is flat, so on a job or a tenant a flat load alone is not
a finding. A note names the job, the tenant, the GPU and the time. It also says
what could be checked. Where the node contacted a listed pool in that time and
the contact could not be put on a job, the note says so. Where there are no
flow records of the node for that time, it says that. A listed pool flow that
was put on the same job or tenant makes the two one finding. A flat load that
cannot be put on a job or a tenant is a low finding. There is one exception:
where jobs with a GPU held the node all that time and no process at all was
recorded on the node, as with an agent run without `--host-pid`, a flat load
alone is a note too. With contact to a listed pool or another network sign of
the node in that time, it stays a finding. A regular flow to a peer
on no list stays a finding of the node, so a miner that talks to an unlisted
pool gets only that low finding and the note on Slurm (`s2-slurm` below). A
note on the finding of the node says which job held the node then, if one did,
without naming it as the owner.

**XLR-001 and usage that names no pod.** Utilization alone, on a node where no
job with a GPU runs, is judged in rounds. The round length around a sample is
the 75th percentile of the gaps between the samples of that GPU within 10
minutes of it, so a changed agent interval or a second recording of the same
node does not throw it off. A sample is busy at 10% utilization or more (or
`--min-util`, if higher), and stands for the time to the next sample, at most
one round. When no process explains the load, it is real use once the busy
rounds add up to 5 minutes (less 2% for jitter) within 10 minutes, with at
least `--min-rounds` of them. A job with a GPU on the node in between ends the
stretch. Where rounds are far apart, the window grows to `--min-rounds` rounds.
Shorter pieces also add up: stretches of at least `--min-rounds` busy rounds
each that together make 5 minutes and start within one hour are real use, and
the finding says how many it adds up. A sample that shows no use, or a job with
a GPU, ends a stretch. A sample that is missing does not, and neither a job nor
a restart of the agent starts the sum again. On a GPU that a process holds,
`--min-rounds` busy samples in one window are enough, so short use still
counts. A process seen in fewer than `--min-rounds` rounds of a window does not
count as holding a GPU. Load and processes are one finding only when the
processes were seen in `--min-rounds` rounds while the load went on, or within
a round of it, and on the same GPU. A process whose GPU is not known (MIG, or
no device number) is never joined. Otherwise they are judged apart, and the
load says so when a process was seen with it too little to count or on a GPU
that is not known. Load judged apart has to pass the 5 minute limit on its own.
When a process on an unknown GPU was seen with it in `--min-rounds` rounds or
more, the finding does not say that only allowed processes held the GPU, and is
not held at low for that. [NVIDIA's own
daemons](#a-slurm-node-without-scontrol) hold every GPU. One that is still a
finding is judged apart from the load: it lets none of it past the 5 minute
limit, and does not stop it from being low where only allowed processes were
seen. It does not keep a flat load from being put on its job either. When such
daemons are the only processes of the finding, they held every GPU of the load
and both cover the same time, the report has one finding with the evidence of
both. Both cover the same time when, for every loaded GPU, the daemons have
records from the start of the load to its end, with no more than two rounds
missing in a row, or three at the very start or end of the load. The daemons
are shown and are no second sign, so the finding is rated as the higher of the
two would be alone: medium at most. Where no `--sacct-span` covers either of
them it is low. On a Slurm node whose usage is recorded, a daemon that held a GPU
of a load is named in a note of the load's finding, as present and not as the
cause. The 10% and the 5 minutes are assumptions that no cluster has confirmed
yet: an idle GPU can read a few percent, and a health check such as a short
`dcgmi diag` runs for a few minutes at most. Samples that do not count are in a
note with the highest value, and say nothing else in a finding. A sample
without a utilization value is never read as idle. A GPU whose records go on
without one for 30 minutes is not judged by XLR-002, which degrades the rule;
shorter holes are a note. XLR-001 is degraded where a GPU is without a value
for 5 minutes or more, in `--min-rounds` records in a row, while no job held it
or a process outside every job did. NVIDIA's daemons and `--host-allow`
processes do not count as such a process. Where there is nothing to judge (no
such process on the GPU, and every process could be read), up to 10 minutes
without a value are a note, such as while a driver is restarted. That also goes
for a free GPU of a node where jobs hold other GPUs. The 10 minutes are
measured from the sample before the hole to the one after it, so 10 minutes of
empty samples at 15 second rounds make 10 minutes 15 seconds and `correlate`
exits 3. Longer, or a GPU with no value in the whole recording, degrades the
rule. A process of a job that was given no GPU counts as something to judge.
The report names the GPU and the stretch. A GPU cut into MIG instances gives no
utilization value, so on such a GPU with no job XLR-001 stays `degraded` and
names MIG: this is a known limit.

This has four limits. Load is missed when no piece of it lasts `--min-rounds`
rounds, or when the pieces make less than 5 minutes in every hour (for example
one check of 4 minutes a day); a process that holds the GPU is still reported
from the `/proc` records, and the notes give the time that was not counted. A
health check that runs every few minutes, or after every job, adds up, and the
finding says so. At rounds of 20 seconds or less, a check of 1 minute every 10
minutes is 6 minutes an hour and may be a finding. Load that is on for 30
seconds and off for 60 never makes a piece of `--min-rounds` samples at 30
second rounds, so it stays a note, with its total time. Name the program of a
check with `--host-allow`. That rates the finding low and does not remove it,
so `--fail-on medium` lets it through and `--fail-on low` does not. The
`--min-rounds` limit depends on the collection interval: at 60 second rounds a
piece of 2 minutes is 2 rounds, never adds up, and only shows in a note with
its total time. At rounds of 5 minutes, a check that runs every 5 minutes and
is always sampled looks like steady load and is reported. Close to the limit, a
few seconds of jitter in the sample times can decide. Where one sample covers a
whole job, as with 2 minute jobs and 2 minute checks at rounds of 2 minutes, a
check can be taken for steady load. When the only processes seen on the GPU
during real use are on `--host-allow`, the finding is rated low and says so.

Some signals do not look at Slurm jobs yet. XLR-002 does not report a late or
miner-named process for them, since to that signal they are host processes.
XLR-003 takes an idle GPU as support only for a pod. XLR-005 does not check a
Slurm node for silence.

[XLR-040](#agent-heartbeat-xlr-040) is apart from these: it reads only the
heartbeat records of the agent, and it can be `not_evaluated` without making a
run incomplete.

[XLR-007](#stolen-accounts-xlr-007) (S1, a stolen account) is apart too: it
reads only the login and job events of `--events`.

Platform pods of the GPU Operator are exempt from XLR-001 the same way they
are from ANM-001. The exemption goes by namespace and pod name, so reserve both
`gpu-operator` and `nvidia-gpu-operator` with an admission policy, also the one
you don't use: a tenant who can create it can copy the names.

A device plugin or exporter installed in another namespace, such as
`kube-system`, is reported. If tenants cannot create pods there, name it with
`--platform-namespaces`. A GPU process of a DaemonSet pod in a declared
namespace then is no XLR-001 evidence, as long as every record of the pod says
that a DaemonSet owns it. A note names the pods, and `declaredPlatformPods` in
the JSON report lists all of them. GPU usage
attributed to the pod still counts. XLR-005 reads the declaration too, when it
looks at who holds a [shared GPU](#shared-gpus-and-xlr-005). No other rule
changes. This option is about pods; `--platform-tenants` is about who may talk to whom (XLR-004).
[TELEMETRY.md](TELEMETRY.md#anomaly-model) says what the declaration trusts.

`--host-allow` names host processes that may hold a GPU outside a job. An
entry that starts with `/` is an executable path and must equal the `exe` of
the record. A bare name is compared with `comm`, which a process can set
itself, so it is accepted only for a record that has no `exe`, and the rule
reports how many records it let pass that way. Matching on the path is still
no proof of which program runs. Use the list for host processes you control.

NVIDIA's daemons at their usual paths get a note in place of a finding on only
some nodes: a Kubernetes node where pods use every GPU the daemon holds, a
Slurm node beside a GPU job without `--scontrol-jobs`, and a Slurm node with no
GPU job whose agent records usage (`--slurm-node`). On a Kubernetes node with a
free GPU the finding stays, as in 0.4.0, because the agent does not record the
use of a GPU without a pod there yet; name the daemon with `--host-allow`.
[The rules](#a-slurm-node-without-scontrol) have the details.

A Slurm job covers GPU use on its node only if `AllocTRES` gives it a GPU. If
no job in the whole file names a GPU, the cluster probably does not record
GPUs in TRES; the counts are then unknown and the records are not judged.
An export that holds only CPU jobs counts the same way, also at a site that
does record GPUs. Load during such a job then does not count as idle load, so a
finding can be missing. Export all jobs, not a selection.

A job with shards or MPS holds part of a GPU, and `AllocTRES` shows that only
when `AccountingStorageTRES` lists `gres/shard` and `gres/mps`. A row with
either, or an `scontrol` record with shards, covers the processes of that job.
It covers nothing outside the job: a process in no job cgroup on such a node is
still a finding. Without them such a job looks like a job with no GPU, and when
only such jobs run on a node, its processes are reported as use on a node whose
jobs were allocated no GPU. To settle it, add `gres/shard` and `gres/mps` to
`AccountingStorageTRES` (jobs that start afterwards show them), or give
`--scontrol-jobs`.

#### A Slurm node without scontrol

`sacct` does not say which GPU a job got, so without `--scontrol-jobs` the job
processes on a node are all taken to use what their job was given. A process in
no job cgroup is different: it is outside every job, whichever GPU it holds. On
a node that a GPU job holds, such a process is a finding rated medium when it
holds a GPU for `--min-rounds` rounds. The finding does not say whose GPU it
was.

This needs the GPU device numbers in the record (`gpuMinors`) and at least one
job process on that node in the recording, which shows that job cgroups are
recognized there. Without both, the records are counted as not judged. From
`--min-rounds` rounds on a node, the rule is then `degraded` and the run exits
3; fewer rounds could not have been a finding and get a note. Sites where Slurm
makes no job cgroups stay like that, since there it cannot be judged. A process
that holds only a mapping of the GPU (`deviceMatch: path`) has no device number
and is judged by the name of the device.

NVIDIA's own daemons hold GPUs outside every pod and job. The table says when
they get a note in place of a finding.

"Usual path" means `/usr/bin/nvidia-persistenced`, `/usr/bin/nv-hostengine`,
`/usr/bin/dcgm-exporter` or `/usr/bin/nv-fabricmanager`, outside every pod and
job. "From the start" is defined below the table, "confirmed" after it.

| Node | A daemon at a usual path gets a note, not a finding, when |
|---|---|
| Kubernetes | it was there from the start and pods use every GPU it holds (also time-sliced) |
| Slurm, a GPU job holds the node | it was there from the start, or it is confirmed and its usage is recorded |
| Slurm, no GPU job at that time | its usage is recorded (`--slurm-node`), and it is confirmed, or it was there from the start and its GPUs show less than 5 minutes of load in all while no GPU job holds the node |
| Slurm with `--scontrol-jobs`, node in `--gpu-index-nodes`, its GPU given to a job or not known | never |

A daemon is confirmed when all of these hold. The running program is the same
file (device and inode) as the one at that path seen from the node's root. It
is in no job and no pod. And it runs as user ID 0, or as a user ID below 1000
directly in its own service:

| Program | Service |
|---|---|
| `nvidia-persistenced` | `nvidia-persistenced.service` |
| `nv-hostengine` | `nvidia-dcgm.service` or `dcgm.service` |
| `dcgm-exporter` | `nvidia-dcgm-exporter.service` |
| `nv-fabricmanager` | `nvidia-fabricmanager.service` |

Anything missing counts as not confirmed. With `--slurm-node` the agent records
the file check (`exeVerified`), and with `--host-pid` the user ID and the
service ([fields](telemetry-schema.md#systemd-unit)). Records of an older agent
have none of this.

So these need `--host-allow` after a restart: a daemon in a container; one that
does not run as root and is in a service with another name, in a slice of its
own, started by hand under its own account, under `DynamicUser`, or under an
account with an ID of 1000 or more; and any daemon that does not run as root on
a node where the agent cannot tell the service, such as an agent that runs in
Docker.

The 5 minutes in the last row of the table are summed over the whole recording,
so occasional short checks add up in a long one.

A finding about NVIDIA's daemons alone is rated medium at most, as in 0.5.0.

Where the table says finding, it stays as in 0.4.0. Leaving a daemon out takes
the usage of its GPUs, and on Kubernetes the agent does not record the use of a
GPU without a pod yet. Name the daemon with `--host-allow` on such a node.

On a Slurm node whose usage is recorded, load that nobody was given is a finding
of its own once it has lasted as long as use outside a job has to (5 minutes). A
daemon that held the GPU is named in that finding as present, not as the cause,
because its path is no proof. A shorter load, such as a health check, leaves the
node as it is without load. Beside a GPU job, the daemon is a finding only when
such load on a GPU nobody was given lasts that long. A sample that stays for up
to 45 seconds or two rounds after a job ended is still that job's.

A confirmed daemon needs no record of its start there, so one that was
restarted, as after a driver upgrade or when the exporter is updated, is a note
too while no load is unexplained. Load that comes later is not put on it. Usage
of every GPU it holds has to be recorded around that time, or the exporter has
to have given nothing at all (the heartbeat says so). Without that, only a
daemon that was there from the start is left out, as the table says.

While a GPU job holds the node, load on a GPU on which no job process and no
other process was seen is not a finding, because which GPU each job was given
is not known. A note names the GPU and the total time with load, every sample
of 10% or more counted; less than that gives no line. A program on
`--host-allow`, NVIDIA's or not, does not count as an explanation and is named
in the note. Where not every process of the node could be read, a note of its
own says that what explains the load cannot be told, and so does one where no
process at all was recorded on the node. A job that ended just before excuses
only the GPUs it was seen on. It excuses all of them where the agent had a
device's name but could not check its number, or where the usage record has no
GPU number. A job of which no process was seen excuses nothing. What is left of
a job for up to 45 seconds or two rounds is left out.

An exporter that gives nothing leaves the load of that time unseen.
[XLR-040](#agent-heartbeat-xlr-040) reports it when it lasts longer than 3
minutes and longer than 4 collection intervals. A shorter outage is a note.

Memory in use on a GPU that only these daemons hold, with no load, is named in
a note with the highest value. Memory alone is not counted as use.

The rule covers a Kubernetes node (one with a pod inventory) and a Slurm node.
A process gets the note when all of these are true. A Slurm node also needs
heartbeats in the recording: nothing else marks its rounds, so nothing else
shows who was there from the start. A confirmed daemon on a Slurm node whose
usage is recorded is the exception described above: there the start is not
asked for.

- its `exe` is exactly `/usr/bin/nvidia-persistenced`,
  `/usr/bin/nv-hostengine`, `/usr/bin/dcgm-exporter` or
  `/usr/bin/nv-fabricmanager`;
- it is in no job cgroup and no pod, also not in a pod cgroup whose pod the
  agent could not name;
- the first record of the process is within 5 minutes of the first round
  recorded of the node, or of the start of an agent run (a heartbeat with number
  1), and in any case in one of the first two rounds. An agent that restarts
  later does not vouch for a process that was recorded before. Rounds with
  nothing but a heartbeat count. While the agent could not read all processes,
  the start goes on to the first round in which it could, five rounds at most;
- no second process held a GPU under the same path on that node at the same
  time for `--min-rounds` rounds. If one does, neither is taken for the daemon,
  and the finding and a note say so. A daemon that forks for a round or two is
  left alone;
- on Kubernetes, usage of every GPU it holds was recorded (`gpu_usage` records,
  from dcgm-exporter) within three rounds of the record. Without it the process
  is a finding, which says so. A sample that is missed now and then does not
  matter. A record counts when it has a utilization or a memory value, or
  `zeroUnknown`, as on a shared GPU; the note then says that the load could not
  be put down to a pod. Beside a GPU job on a Slurm node without
  `--scontrol-jobs` no usage is asked for, and the note says that the load could
  not be checked.

With `--scontrol-jobs`, on a node in `--gpu-index-nodes`, a process at a
daemon's path on a GPU that was given to a job, or whose job is not known, stays
a finding, which says that it may be NVIDIA's daemon. There the load looks like
the job's, so nothing but the path would speak for the process. Check it on the
node, then name it with `--host-allow`.

A daemon is never left out silently: a note gives the path, the nodes and the
number of processes and records, on a node that a GPU job holds the GPUs and
whose they are, as far as the input says, and the GPUs whose load could not be
checked. The exit code stays 0. Only `--host-allow` removes the note. A process
under one of these paths that turns up later is a finding, and so is a binary
that was replaced while running, whose `exe` ends in ` (deleted)`. A daemon
that is restarted while the agent runs, as after a driver upgrade, is a finding
too: allow it by path. On a Slurm node whose usage is recorded, a confirmed
daemon is different, as described above.

The path alone is no proof. What leaving a daemon out rests on is when it was
first seen and who has its GPUs, so know what those do not show:

- every new recording starts again, so a process that was left running the day
  before counts as there from the start;
- load on a GPU that a pod or job has is taken to be theirs. A process on the
  host, outside every pod, that shows a daemon's path and shares such a GPU gets
  only the note.

Such a process is not reported. The note counts it under the path it shows.

Job processes on a node that two or more GPU jobs share are not judged, and a
note says how many records that is.

A process of a job to which `sacct` gives no GPU, holding one beside a GPU job,
gets a note and never a finding. `sacct` lists only what
`AccountingStorageTRES` names, so this is either use outside the allocation or a
shard or MPS job that the accounting does not record. The note names the job,
the node and the number of rounds, and `--scontrol-jobs` with `--gpu-constrained-nodes` can tell them apart. It is the
same when the rows of the job are empty or contradict each other. A job whose
own row shows `gres/shard` or `gres/mps` holds a GPU that way and is not
mentioned. A job number that `sacct` does not list on the node gets a note too:
it may be an array task, whose number cannot be told from the `sacct` output.

None of this has run on a real GPU node.

### Shared GPUs and XLR-005

With time slicing or MPS several pods hold one GPU, and by default dcgm-exporter
writes its samples for only one of them, not always the one that computes
([4.9.0 source](https://github.com/NVIDIA/dcgm-exporter/blob/4.9.0/internal/pkg/transformation/kubernetes_enrichment.go)).
The others look like pods that hold a GPU and have no usage, and the named one
can look like a pod with usage and no process. Neither is a finding when all of
this is so in that round:

- the pods of the node ask for more GPUs together than the node has, counted
  from the pod records and the GPUs seen in usage and process records;
- the pod itself asked for a GPU;
- the GPU in question shows the sharing itself. For a pod that holds GPUs and
  has no usage, another pod that asked for a GPU is named for every one of
  them. For a named pod without a process, another such pod holds every GPU it
  is named for. The exporter's GPU index is taken to be the device number;
- every pod that holds the same GPU asked for one. For a pod that is named and
  has no process, every pod that holds any GPU of the node. Platform pods are
  left out: the GPU Operator's DaemonSets in `gpu-operator` and
  `nvidia-gpu-operator`, and DaemonSet pods in a namespace given with
  `--platform-namespaces`;
- no two pods are named for one GPU (then the exporter names every pod), and
  the node has no MIG instances.

A pod whose request is unknown (an unresolved DRA claim) on such a GPU makes it
"not judged", and the run is incomplete. Otherwise a note names the pods that
were left out, up to 10, and the exit code does not change. So a shared GPU is
not checked for this disagreement: a real loss of one pod's samples there is
not seen.

Two limits. When the node's pods ask for no more GPUs than it has and two of
them still share one, the finding stays. Every finding of this kind says that
sharing can be the honest cause. The device plugin
[spreads replicas over the GPUs](https://github.com/NVIDIA/k8s-device-plugin/blob/v0.20.2/internal/rm/allocate.go)
by default, so this should be rare. The rule itself has not run on a real
shared GPU. The exporter was, see
[values per pod on a shared GPU](TELEMETRY.md#values-per-pod-on-a-shared-gpu).

One finding can also get lost. A pod is named for its GPU and its process is not
seen, another pod with a request has opened that same GPU, and the node's pods
ask for more GPUs than it has. The records then look like the healthy case of a
named pod that has no process yet, and nothing is reported.

A pod whose usage record says
[`zeroUnknown`](TELEMETRY.md#zeros-that-are-not-a-measurement) has no known
load for that time. XLR-001, XLR-002 and XLR-005 do not judge it and say so in
a note. They are `degraded` only when the pod talks to a listed pool and its
utilization was never measured, or not for 30 minutes in total. XLR-003 counts
an idle GPU during a large transfer toward the severity. It cannot do that with
unknown values, so such a finding can be one step lower than in 0.4.0, and a
note on it says why.

### Slurm: which job holds which GPU

The readers were written from the Slurm source. They have run on the output of
a real Slurm 25.11.9 in containers with made-up GPU devices
([what ran](GUIDE.md#what-has-run-on-a-real-slurm)), so what a job holds open
on a real GPU is still untested there.

`sacct` says how many GPUs a job got, not which ones. `scontrol` says which,
while the job runs. Save it on the cluster, then pass it next to `sacct`:

```
scontrol -d show job --json > jobs.json   # all jobs; -d is what adds the GPUs
scontrol listpids  > pids-gpu01.txt 2>&1   # optional, run on the node

gpuwarden correlate --telemetry agent.jsonl --sacct sacct.txt \
  --scontrol-jobs jobs.json --scontrol-pids gpu01=pids-gpu01.txt \
  --gpu-constrained-nodes 'gpu[01-04]' --gpu-index-nodes 'gpu[01-04]' \
  --host-allow /usr/bin/nvidia-persistenced,/usr/bin/nv-hostengine
```

Only the JSON form is read (Slurm 24.11 or later, `data_parser` v0.0.41 on,
without `+complex`). The text form of `scontrol show job` prints job names and
comments as the user wrote them, line breaks included, so a user could write a
whole record into one and have GPU use blamed on someone else, or hidden.

`sacct` stays the timeline. `scontrol` only adds GPU indices to a run that
`sacct` also shows, matched on job id, start time (within `--skew`), user,
account, node list and GPU count. A job usually keeps its GPUs for the whole run, so a snapshot taken at any
time during it is good for all of it. Slurm can shrink a running job
(`scontrol update NumNodes=`): snapshots from before and after then disagree
and neither is used, and a single snapshot from after the change says nothing
about the nodes the job gave back. A job that no snapshot caught has unknown
GPUs, and what depends on them is counted as not judged. `slurmctld` sends no
GPU detail for a job that has ended, so such a record adds nothing. Take
snapshots often if jobs are short (from cron, or from a prolog), and give
every file with its own `--scontrol-jobs`. Records of one run that disagree
with each other are not used, and input with jobs of two clusters is refused.
When the `sacct` files name a cluster and `scontrol` reports another, or two,
no job of either input is used.

On a node without job steps `scontrol listpids` prints only `No job steps
exist on this node.`, on stderr, so keep that in the file. A `PID` of `-1` on an
`extern` step (`PrologFlags=Contain`) is a step without a process and is
skipped.

The job of a process comes from its cgroup, which the agent records as
`slurmJob`, or from `scontrol listpids` for a record without it. The
environment of the process is never read, because the tenant writes it.

With this input XLR-001 also reports:

| Case | Needs |
|---|---|
| a job's processes hold more GPUs on a node than the job was given there, including a job that was given none | the job's `scontrol` record and `--gpu-constrained-nodes` |
| a job's processes hold a GPU index the job was not given | the record, `--gpu-constrained-nodes` and `--gpu-index-nodes` |
| processes of two jobs hold the same GPU, and both jobs were given whole GPUs of their own | both records and `--gpu-constrained-nodes`. Neither job may be suspended, and both must be more than `--skew` inside their run |
| a process in no job cgroup holds a GPU that a job on the node was given | the records, `--gpu-index-nodes`, a record from an agent that writes `gpuMinors`, and at least one job process on that node in the recording |
| a GPU is in use outside every job (a process in no job cgroup, or a `gpu_usage` record without a pod that shows utilization) and no job on the node was given it | the records of all jobs on the node at that time, and `--gpu-index-nodes` |

The third case is the finding for an exclusive GPU used by two jobs. It is
part of XLR-001 and not a rule of its own: one of the two uses has no
allocation behind it, which is what XLR-001 is about, and `scontrol` alone
cannot say which one. There is one finding per node and run of a job (or pair of jobs, or use
outside every job), with the GPUs of all its rounds, and each sentence of the
reason names the GPUs it is true for. A condition has to last: `--min-rounds`
rounds with no gap longer than four collection intervals (at least 3 minutes,
at most an hour, and never less than one and a half intervals), whatever GPUs
they show. Rounds further apart do not add up. The interval is taken from a
node's rounds when there are at least 10 and half of the gaps agree. Otherwise
the 3 minutes apply, and use that does not last is counted as not judged.

Use that was seen but did not last is named in a note with its count. When one
run of a job does it in `--min-rounds` or more separate bursts, none long
enough on its own, it is a finding rated low: stopping every few minutes
should not make misuse free, and short stretches do not show enough for more.

Severity is medium: `sacct` with `scontrol`, and `/proc`. A finding about a
job never has GPU layer evidence, because DCGM samples without a pod are not
tied to a job. Use outside every job reaches high when `gpu_usage` records
show a GPU that the reported processes hold at that time.

**`--gpu-constrained-nodes`.** Name a node here when Slurm runs with
`ConstrainDevices=yes` there. Without it a job can open every GPU of the node,
and a CUDA program often does, so comparing what a job holds with what it was
given would report ordinary jobs. On other nodes the first three cases are
counted as not judged.

**`--gpu-index-nodes`.** A Slurm GPU index is a position in Slurm's own list
of the node's GPUs: PCI bus order with `AutoDetect=nvml`, or the order of the
`File=` entries in `gres.conf`. The N in `/dev/nvidiaN` is the kernel's minor
number, and the two need not agree (the `gres.conf` man page says so). DCGM
has its own numbering too. So name a node here only after checking that index
N is `/dev/nvidiaN` and DCGM GPU N, with `slurmd -G` on the node and
`nvidia-smi -q` (Minor Number).

Not judged, and counted in the reason of the rule:

- jobs that hold shards or MPS (the GPU has several users by design), or a GPU
  type that looks like a MIG profile such as `1g.5gb`;
- a job without a usable record: no snapshot caught it, its list of indices
  may be cut or does not match its count, or its records disagree;
- two jobs given the same index at the same time;
- a suspended job beside another job on one GPU;
- a process whose job cannot be told, or a cgroup and `listpids` that disagree;
- a node that no `sacct` row names, for example when the agent writes full
  host names and Slurm short ones;
- `scontrol` records that could not be read, and all of them when they name two
  clusters;
- records of running jobs that match no `sacct` row. An older `sacct` file also
  silences the check of use outside every job on those nodes.

A process that holds the capability of a MIG instance (an `nvidia-caps` minor
above 2) while `scontrol` gives its job whole GPUs is judged as whole GPUs.
The conflict is counted, and a finding about it has lower confidence. If the
node is cut into MIG instances under a GPU type that is not a profile name,
do not name it in `--gpu-constrained-nodes`.

`--host-allow` applies to processes outside jobs. Daemons such as
`nvidia-persistenced` and the DCGM host engine run outside every job and hold
all GPUs of a busy node. On a node in `--gpu-index-nodes`, a GPU that was given
to a job looks the same with a daemon on it as with any other process, and a
path is no proof, so such a daemon is a finding: check it on the node and allow
it by path, as in the command above. A daemon that holds only GPUs no job was
given is a finding too, until the agent records the usage of free GPUs
([the rules](#a-slurm-node-without-scontrol)). A process inside a job is judged against that
job's GPUs whatever it is called.

### Severity and confidence

Every finding lists its evidence per layer: the reason in plain words, how
many source records support it, and up to five of them as `file:line`. When
the evidence is that a record is missing (no job covers the node, no process
in the pod), the count is 0 and the references point at nearby records.

That no job in the `sacct` output held a node or a GPU counts only inside a
period stated with `--sacct-span`, since the file may otherwise leave the job
out. The same goes for "the jobs there were given no GPU". Outside it the
finding stays, a note says what was not counted, and the severity comes from
the other layers. What the pod inventory or the job cgroup of a process shows
counts either way. For XLR-001 one round inside the period is enough, even if
the use began before it. XLR-003 needs the period to cover the whole transfer.
A rule that held evidence back this way is `degraded`, with the reason, so the
run exits 3.

The severity is the number of layers that contribute evidence:

| Layers with evidence | Severity | Confidence |
|---|---|---|
| 1 | low | 0.3 |
| 2 | medium | 0.6 |
| 3 or 4 | high | 0.85 |

So one signal on its own never rates above low, however strong it looks. Two
cases are capped at low although two layers speak, with a note: a single
small contact between two tenants (fewer than 3 flows and less than 64 KiB),
and a silent node when no flow record inside the silence can tell a stopped
agent from a node that was down (no network layer, no flows for that node or
time, or only records that cover a longer time than the silence). A join that was not unique (two tenants could have held
the node) lowers the confidence by 0.1. The confidence is a fixed number per
case. It is not a probability and was not calibrated.

XLR-004 can only draw on two layers, so it never rates above medium. When
several tenants hold one end of a flow, its reason says `one of tenant a, c`
and the finding names no tenant and no job for that end.

A flow record can cover a long time, and jobs come and go on a node. XLR-003
names a Slurm job and tenant for a node only when every flow record behind the
finding lies inside that one job from start to end. XLR-002 never names a job
for small flows at regular intervals to an unlisted peer alone, since a daemon
of the node makes the same pattern. A listed flow or a process in a job cgroup
carries the name, and is judged without them ([the
terms](GUIDE.md#what-a-match-gives)). A listed flow may fit two jobs when they
follow each other within the clock skew, and then the name needs a record that
begins more than 31 seconds inside its job. These terms for listed flows are
XLR-002's. XLR-004 also names a job for an end of a flow that is a node, when
the flow lies inside that one job, give or take the clock skew. In each of
these rules a name from flow records also needs a node that runs no pods, since
a pod on the host network looks the same, and a `--sacct-span` that covers
those records, since a job may otherwise be missing from the file
([why](GUIDE.md#the-sacct-file)). Otherwise, and when rows of the `sacct`
output could not be read, the finding stays, leaves the job and tenant out, and
says why. A job that was still running counts up to the stated end of its
`sacct` file, or without one up to the last time in that file.

### Rules that could not run, or not fully

A rule that lacks a layer it needs is listed as `not_evaluated` with the
reason. A rule that ran is `degraded`, with every cause in `reason`, when:

- one of its corroborating layers is missing;
- a layer it reads is degraded: a file given for it could not be read, or
  rows of the `sacct` output were left out;
- its layers do not cover the same nodes and time. Layer presence is not
  global: one flow record does not make the network layer cover a day of
  telemetry. The rule says so when the flow records start later or end
  earlier than the telemetry (by more than 5% of its length, or 5 minutes),
  when a node with telemetry appears in no flow record, or when a node
  reports GPU use but no GPU process;
- it could not judge some records, with a count for each cause: records on
  nodes the scheduler layer does not cover, rounds in which the pod inventory
  was not read, pods with DRA claims that could not be resolved, host
  processes on a node held by a Slurm job whose GPU count is unknown or whose
  `sacct` rows contradict each other, flows with an end that maps to no job,
  to a job without a tenant or to a node that several tenants hold, long flow
  records that hold more than the limit in total but not on average, nodes
  without a pod inventory to act as a heartbeat.

For the flows on a node that several tenants hold, the choice was between a
low finding marked ambiguous and "not judged". They are not judged: on a
shared node that is every flow, and a low finding for each would bury the
findings that say something.

### Not applicable is not the same as missing

Some checks cannot run on some nodes by design. A Slurm node has no pod
inventory, so the silence check of XLR-005 has no heartbeat there. If that
counted as missing, every cluster with Slurm nodes would exit 3 on every run,
and a warning that is always on gets ignored.

Tell the command which nodes these are:

```
gpuwarden correlate ... --slurm-nodes 'slurm-node-[0-1],login1'
```

For the declared nodes the rule lists the check under `notApplicable`, apart
from `reason` and `notes`, and it does not make the rule degraded. The
blind spot is still there and the text says so: a stopped agent on those
nodes is not seen.

This is decided from what you declare and never from the data. A node that
sends no inventory may be a Slurm node, or its agent may have failed or been
stopped, and a tenant can cause the second. So an undeclared node without
inventory keeps the run at exit 3, and a declared node that does send an
inventory is checked like any other.

A layer is `absent` when no input was given for it, `unreadable` when nothing
could be read for it, `empty` when the files hold no record for it, and
`degraded` when something was read but not everything that was given. An
empty host layer cannot be told from an agent that ran without `--host-pid`,
so it counts as missing. When the agent recorded that it
[could not read every process](TELEMETRY.md#when-processes-cannot-be-read),
the host layer is `degraded`, or `unreadable` without a single GPU process,
and lists the pods in `unreadPods`.

None of these states is a clean result. Exit codes:

| Code | Meaning |
|---|---|
| 0 | no finding at or above `--fail-on`; every input was read in full; every rule ran with all its layers over the same nodes and time and judged every record |
| 1 | a finding at or above `--fail-on`. The default is never, as in `gpuwarden anomaly` |
| 2 | usage error |
| 3 | incomplete: an input could not be read or rows of it were left out, or a rule was not evaluated (except XLR-040 on a recording [without heartbeats](#agent-heartbeat-xlr-040)) or ran degraded. `--allow-skipped` accepts that, except when no rule ran at all |

Exit 0 means the rules had what they need and reported nothing at the level
you asked for. It does not mean that nothing happened: the rules cover five
scenarios with fixed thresholds, and the misses listed under Evaluation exit
0 as well. With the default `--fail-on` (never), a run with high findings
also exits 0.

Because GPUWarden has no flow collector, a run on agent telemetry alone
always ends with 3 unless you pass `--allow-skipped`. So does a run on a
cluster with Slurm nodes that you did not declare with `--slurm-nodes`. A file that cannot be read does not stop the run: it is
named on stderr, its layer is marked, and the run is incomplete.

An agent without `--slurm-node` writes no GPU usage for Slurm jobs. On a
cluster with only Slurm nodes every run then ends with 3, also with
`--slurm-nodes`, `--sacct` and complete flow records: the gpu layer is empty,
and XLR-001, 002, 003 and 005 run degraded. Read the reasons in the report.
`--allow-skipped` accepts them, but it accepts every other gap too.

`notes` of a rule are for information: records allowed by name only, flows
to known peers, flows not reported because two tenants share a node, silences
taken as an outage, rounds dated far from the rest.

## Follow mode

`gpuwarden correlate --follow` reads the telemetry files of the agent while
they grow and runs XLR-001 (GPU use without a matching allocation) every
minute. It is for Kubernetes only, and only for XLR-001. Every other rule,
Slurm, and every other input need a run without `--follow`. It refuses the
flags for those inputs.

```
gpuwarden correlate --follow --telemetry node-a.jsonl --telemetry node-b.jsonl \
  --state follow-state.json --ocsf follow-open.ocsf.jsonl --metrics follow.prom
```

It runs until it gets SIGINT or SIGTERM. It collects nothing itself: the agent
writes the files, and something has to bring them to one place.

**Slurm.** The records of an agent run with `--slurm-node` are read and not
judged: XLR-001 needs the jobs of `sacct` there. Follow mode names such nodes
and the run is not complete until the nodes are forgotten (`--forget-after`).
Findings of the Kubernetes nodes still end.

**Idle nodes.** An idle GPU that no pod holds has no usage record. The
heartbeat of the agent says that the exporter and the processes were read, so
such a node is judged and its findings end. A node without heartbeats (an agent
before 0.5.0), or whose exporter or processes could not be read, is not judged
while it has no records of use and processes, and the run says so.

**Many processes.** Of the processes of a round that nothing tells apart but
their process ID, such as the workers of a data loader on one GPU, follow mode
keeps two. The findings are those of a batch run; the record counts in the
evidence are smaller. In the same way, that the processes of a pod could not
be read is kept once every 5 minutes, as long as the record that says so for
the whole node is there in every round. A pod that stops being unreadable can
so leave the list of unread pods up to 5 minutes early.

**One pod cannot hide the others.** While the window fits in `--max-records`,
nothing is left out. When it does not, a pod may hold a twentieth of the limit
(at least 50,000) as process records, and a node a tenth (at least 100,000).
The oldest records over that are left out first. On a node over its part the
largest pods give up records until all fit, and those that hold little, such as
NVIDIA's persistence daemon, keep all of theirs. The run names the pod or the
node, with the times, and is not complete; its findings stay open, and the rest
is judged and ends as usual. If that is not enough, the oldest records of all
are dropped, and the run names the namespaces and nodes with the most. A path,
command name or cgroup over 512 bytes is cut and ends in `...(cut)`, except a
path named in `--host-allow`.

**A silent node.** When a node that was silent sends again and does not bring
what it missed, the run names the stretch and is not complete while it lies in
the window.

**Files.** Keep all records of a node in one file at a time, as the agent
writes them. One file a day is fine, with every file given: a file whose
records of a node begin after those of the older file ended takes over from
it. Files that were written side by side do not: a heartbeat does not speak for
use or process records that came in the other one, as that one may have
stalled. So a node whose records are split up by kind is not judged while
nothing on it uses a GPU. The same holds if a new file begins in the middle of
a round. A new file takes over only from one that held heartbeats of the node too,
so a new file of heartbeats does not speak for a separate file of use records
that stopped arriving.

**What it judges.** It keeps the last `--window` (2 hours) of each node and
runs the same rule code a batch run uses. A record is judged once the node has
sent records `--lateness` (2 minutes) newer than it, so that a round that is
still being written is not read as a pod that is missing from the inventory.
XLR-001 needs `--min-rounds` rounds of GPU use inside the window. With the
defaults a finding is raised about 4 minutes after the use starts, when the
files are up to date.

**Findings.** A finding is printed when it is raised and when its severity goes
up. It keeps its highest severity while it is open. It ends when the last GPU
use is 15 minutes old, the input is complete, and its node shows that its GPU
use and its processes were read all through those 15 minutes, with no use by
that pod: `gpu_usage` records and, from the agent, `source_state` records of
the proc source, with no hole and no source that reports trouble. A record that
is missing is not proof that use stopped. So use that pauses for more than 15
minutes at a time is raised and ended once for each burst.
While the input is not complete, an open finding stays open and says that it is
not checked. It is never taken as fixed.

When no process anywhere holds a GPU there is no host record, and a batch run
would call XLR-001 degraded. Follow mode takes the rule as evaluated, so the
finding can end, when every node that sends had heartbeats all through the last
15 minutes, each with the dcgm and proc sources read in full, and no GPU was in
use. Without heartbeats the finding stays open.

**What makes the input incomplete**, each named on standard error and in the
OCSF file:

- a node that sent nothing for 5 minutes. After `--forget-after` (24 hours) it
  is forgotten, since a removed node looks the same as a stopped agent. From
  then on its silence does not count: it is named once on standard error,
  listed in the OCSF file and counted in `gpuwarden_forgotten_nodes`;
- a file that cannot be read, was cut, or was written over before it was read.
  A file that is renamed and replaced is read to its end first. A longer copy
  that takes its place, as rsync leaves one, is read on from where the reading
  was, when it has the same bytes at the start and before that point;
- a stretch without records, of more than four rounds and a minute, where a
  file was replaced or the follower restarted. It is named with its times;
- records that had left the window before they could be judged, for one after
  the follower was down longer than the window. Named with their times. It
  does not go back to judge them: run `correlate` over the files for that;
- lines that cannot be read, records dated after now, and records that arrive
  after their time has left the window;
- records dropped to stay within `--max-records` (1.5 million). The oldest time
  goes first, for all nodes and files at once, so a use is never judged without
  the inventory of its time. A tenant that starts very many processes can so
  shorten the window for everyone, which the run then says. The line names the
  namespaces and nodes with the most records, and so do the metrics
  `gpuwarden_follow_window_namespace_records` and
  `gpuwarden_follow_window_node_records` while records are dropped. A finding
  does not end because the limit cut off its records;
- a node that sends records, and no GPU use or process records for more than 5
  minutes. The judged time stands still for it;
- a jump of the machine's clock between two ticks. On that tick nothing is
  dropped or forgotten;
- a start without a state file, until the files or the time cover the window.

A gap that has times also gives the command that judges that stretch from the
files, `gpuwarden correlate --telemetry ... --from T1 --to T2`, for as long as
the files hold it.

A loss counts for as long as the window.

**Outputs.** `--ocsf` holds the open findings and what was not judged, for
`gpuwarden send`. It is replaced at once when a finding, its severity or what
is missing changes, and else at most every `--resend-after` (1 hour). A target
that does not deduplicate (OTLP, a webhook) gets every open finding again with
each of these writes that it is sent.

A finding of a node or pod that was removed for good, and that was open while
the input was not complete, can stay open. To clear it, stop the follower and
remove the `--state` file. `--metrics` is rewritten on every tick. Give it its own file and
exporter: its series have the same names as those of a batch `correlate` run.
`--state` keeps the open findings over a restart, so they are not raised again.
It names pods and nodes and is readable by its owner only. Whoever can change it
can hide a finding, so keep its folder private too. A state file that another
user owns, that others can write to, or that holds times that have not come yet
is refused.

**Watching the follower.** Silence is not a clean result. The metrics file has
`gpuwarden_last_run_timestamp_seconds`, the time of the last tick, and
`gpuwarden_judged_until_timestamp_seconds`, the record time up to which every
node that still sends has been judged. The alerts `GPUWardenFollowStopped` and
`GPUWardenFollowBehind` use them. A follower that stops also stops refreshing
its alerts in Alertmanager, which then resolves them, so act on
`GPUWardenFollowStopped`.

**Size it by records.** The window holds what the agents wrote in 2 hours. In
every 15 second round a node writes one record for each pod, one for each GPU in
use, one for each GPU process (two of a kind, see above), and three more: two
`source_state` records and a heartbeat. A node with 8 GPUs, a pod on each and
nothing else writes 27 a round, and 100 such nodes write 1.3 million in 2 hours.
Each pod without a GPU adds one a round. A pod whose processes cannot be read
adds a little on top of that. The default limit is 1.5 million.

| Nodes, 8 GPUs each | Other pods a node | Records in 2 hours | `--max-records` | Memory limit | Peak memory |
|---|---|---|---|---|---|
| 60 (480 GPUs) | 12 | 1.12 million | default | 3 GiB | 2.1 GiB |
| 100 (800 GPUs) | 0 | 1.30 million | default | 3 GiB | 1.9 GiB |
| 100 (800 GPUs) | 12 | 1.87 million | 2,000,000 | 4 GiB | 2.9 GiB |
| 200 (1600 GPUs) | 0 | 2.59 million | 3,000,000 | 6 GiB | 3.7 GiB |
| 1000, no GPU in use | 0 | 1.44 million | 1,600,000 | 4 GiB | 1.9 GiB |

When the window does not fit, the run says so. It names the namespace that sent
the most, since one tenant can fill a window and more memory is then not the
answer, and the `--max-records` and the memory to set, from what has arrived so
far. It counts about 2000 bytes
of memory a record and 150 MiB on top.

The limit is one budget for the records of every type: a record counts as one,
and the names and lists that it does not share with an earlier record count too,
at 704 bytes a record. So a tenant who starts processes with a new name in every
round fills the budget sooner, and does not make the follower take more.

The other things that grow have limits of their own: 10,000 open findings,
20,000 nodes and as many forgotten ones, 100,000 entries each to fold
processes and pod states, shared names of two windows at most, one unfinished
line of up to 1 MiB for each file, one open file for each `--telemetry`, and in
the metrics the 3 namespaces and 3 nodes with the most records. One count has no
limit: how much each namespace sent in each minute of the window. With 10,000
namespaces it took about 0.15 GiB.

Measured with records made for the test, on Linux, with 15 second rounds and a
2 hour window. In turn, each kind of record was the large one: pods without a
GPU, usage lines, processes, long names and names new in every round, pods that
could not be read, and 1000 nodes that only send heartbeats and states. There
were also 1600 GPUs, restarts over the same files and a window that filled
slowly. These are measurements of those loads, not a guarantee for yours.

In a container with less room the follower lowers the record limit to what
fits and says so (with `--max-records` given, it only warns). It then keeps
less than the whole window: it drops the oldest records, and every run says how
many, names what held the most and is not complete.

| Memory limit | Records held | Peak memory on these loads |
|---|---|---|
| 3 GiB | 1.5 million | 1.7 to 2.5 GiB |
| 2 GiB | 995,000 | 1.2 to 1.7 GiB |
| 1500 MiB | 708,000 | 0.9 to 1.2 GiB |
| 1 GiB | 458,000 | 0.6 to 0.8 GiB |
| 512 MiB | 190,000 | 0.2 to 0.4 GiB |

Under about 256 MiB it stops at the start with exit code 2. It reads the limit
with cgroup v2 and v1. In a container where it can read neither, it says so at
the start.

**A slow start.** The first tick reads the whole files, and nothing is raised
or written before it is done. With 2 hours of files of 800 GPUs it took 16 to
18 seconds here, also at 512 MiB, where most of what it reads is dropped again
and the run says so. Longer files and a slower machine take longer. A line is
dated against the time it is read, so what the agents write during a long
first tick is not taken as dated after now.

A tenant who starts pods or processes with new names in every round makes each
tick slower, most where memory is short, as the garbage collector then runs all
the time. With 8 new pod names on each of 100 nodes in every round, a tick in
3 GiB took about 10 seconds on an idle machine and over 30 on a busy one.
Ticks do not pile up: one that comes due while another runs is run once after
it, and the others are skipped.

At the default limit, 1600 GPUs keep about half of the window, and the run says
so.

It sets `GOGC=40` unless `GOGC` is set, and a goal for the garbage collector
unless `GOMEMLIMIT` is set: 85 percent of the memory limit of the container, or,
where it sees none, 1750 bytes for each record of `--max-records`. The goal is
not a hard stop.

**Not tried** on a real cluster. The tests replay made-up and synthetic
recordings, and check that they give the findings of a run over the whole file.

## RDMA records

S6, misuse of the RDMA network, has its own input. It is written by
`gpuwarden events --from rdma` on each node and passed with `--rdma`:

```
rdma resource show qp -j > qp.json
rdma resource show cm_id -j > cmid.json
gpuwarden events --from rdma --node node-1 --qp qp.json --cm-id cmid.json --out rdma-0900.jsonl

gpuwarden correlate --telemetry agent.jsonl --sacct sacct.txt \
  --rdma rdma-0900.jsonl --rdma rdma-1000.jsonl --host-allow /usr/sbin/opensm
```

The node name must be spelled as in the other inputs. Run all three commands as
root, on the node, in the host PID namespace, one right after another, and do it
at least twice over time, with a new `--out` file each time, since the file is
replaced. The command exits 3 when something could not be read or an owner could
not be told, for example because the process ended before it was looked up.
`--allow-skipped` accepts that; `correlate` still counts what was not judged.

**Counters** come from `/sys/class/infiniband/<device>/ports/<port>/counters`
and `hw_counters`. The command writes only the 11 counters the rules read.
`correlate` reads at most 1,000,000 records from one file and refuses a longer
one as a whole, so keep one file for each node and run, and pass each with its
own `--rdma`. A counter that is missing or cannot be read is left out and
counts as unknown, never as 0. A counter is compared with its earlier value. If
it went back, the node rebooted or someone cleared it, what it counts now is
taken as the least it grew, and the rule is degraded. A reset is not seen when
the counter is past its old value again by the next sample. The classic counters stop at their largest value
(255 for `link_downed`, 65535 for `symbol_error`); a counter that is there
can't show more errors, and the rule is degraded.

**Owners.** A resource of the kernel (NFS over RDMA, IPoIB, storage clients) has
a kernel name and no PID, and is never blamed on anyone. For a process,
the command reads its cgroup and executable from `/proc`. The owner stays
unknown, and is not judged, when `rdma` sends no PID (a container that can't see
the process), when the process is gone, when it started after the list was saved
(the PID was reused), or when the cgroup is not recognized. The time of the list
is the modification time of the file, the older one when both lists are given,
so don't copy them before you collect. A list saved more than 10 minutes before
the run, or more than a minute after it, is not used, and its source is an
error. When a cgroup names a pod where no
kubelet puts pods, it is not known whether the process is a pod's or the
host's. It gets a low XLR-020 finding that names no job or pod, whatever
`--host-allow` says, and the rule is degraded. Records of the same program or
PID seen outside every pod are the same finding. No command line and no environment is
read.

An owner counts only if it was there at that time. A pod must be in the
inventory of the node then, not only at some other time. A Slurm job must hold
the node then, by its number. The cgroup of a process has the number
`slurmctld` gave the job, while `sacct` writes array tasks and parts of
heterogeneous jobs in another form and no SLUID. With such a job on the node,
a number that `sacct` does not list anywhere is not judged. While such a job
runs on a node, its own queue pairs are not judged either, so the rule stays
degraded there, and an orphan with a number `sacct` never lists is hidden. From
Slurm 26.05 with cgroup v2 the cgroup carries the SLUID, so this is the case
for every job.

**One finding per owner.** All resources of a pod or a job on a node are one
finding, whatever the programs are called. Host processes are one finding per
program, joined when they share a PID, because a running program can be
renamed. A host program that changes both its name and its PID between
snapshots still shows up as separate findings, each seen once. The other way
round, a PID that the system gave to a second, unrelated program joins the two,
however far apart they ran. The finding names both, and may rate medium where
two low findings would be right.

The identity of an XLR-020 finding holds the program names and, when there is
only one, the PID. A new program in a pod or job, or a restart with a new PID,
therefore makes a new identity, so an accepted finding comes back.

**Time without records** makes the rules degraded, and the reason names each
node and the time. For counters that is the part of the telemetry before the
first sample and after the last one, since counters add up in between. A list
of queue pairs shows one moment, so for XLR-020 a gap between lists counts too,
when it is longer than 15 minutes, than four times the usual interval (up to
an hour), and than the usual interval plus a quarter (up to two and a half
hours). A list of connection IDs alone is not enough: a node without a
list of queue pairs makes XLR-020 degraded.

| Rule | Scenario | What must be true | Severity |
|---|---|---|---|
| XLR-020 RDMA resource tied to no job or pod | S6 | a process that is in a pod the inventory never lists, in a job cgroup on a node that no `sacct` job holds, or outside every pod and job on such a node, and not named in `--host-allow` | medium when seen in two snapshots at least a minute apart, low in one, or when only the host layer speaks |
| XLR-021 RDMA partition or memory access errors | S6 | `port_rcv_constraint_errors`, `port_xmit_constraint_errors`, `resp_remote_access_errors` or `req_remote_access_errors` grew between two samples | low |
| XLR-022 RDMA link errors | fault | `symbol_error`, `link_error_recovery`, `link_downed`, `port_rcv_errors`, `port_rcv_remote_physical_errors`, `local_link_integrity_errors` or `excessive_buffer_overrun_errors` grew | low |

The counter rules have one layer of evidence, so they never raise an alarm.
They are kept apart so that a bad cable does not look like misuse, and link
errors on a port hide nothing that XLR-021 reports there.

What to know before you read a result:

- None of this has run on a real RDMA device. The formats were taken from the
  Linux kernel (`drivers/infiniband/core`, the sysfs ABI document) and iproute2
  (`rdma/res-qp.c`, `rdma/res-cmid.c`).
- Sysfs has no P_Key or Q_Key violation counter for a host port. The constraint
  error counters include failed partition checks, but the ABI document
  describes them for switch ports, so expect them to stay 0 on many adapters.
- The mlx5 and bnxt_re drivers have the `*_remote_access_errors` counters.
  Where a driver has none, XLR-021 is degraded and says which counter is
  missing.
- Programs with bugs cause access errors too. Read XLR-021 as a place to look.
- Run host daemons that use RDMA (a subnet manager, a storage client in user
  space) past `--host-allow`, by the path of the executable. A name is not
  accepted here. The path counts only when the command found that the file
  at that path, seen from the root of the node, is the program that runs: a
  user can mount over `/usr/sbin` in a mount namespace of their own and show
  any path. The list still trusts the program, not who started it or with what
  in its environment.
- A pod or job name in a cgroup counts only where kubelet or Slurm creates it.
  One made below a service or a container, and a cluster that runs inside a
  Docker container seen from its host, is not taken for a pod, and its owner is
  not judged.
- A host process on a node that a Slurm job holds is not judged, since it may
  belong to the job. Neither is one that used RDMA only between two snapshots.
- A node with no RDMA hardware that is in the other input makes XLR-020 to
  XLR-022 degraded. The records can't tell it from a node you forgot.

## Stolen accounts (XLR-007)

```
gpuwarden events --from sacct --in sacct.txt --out jobs.jsonl
gpuwarden events --from sshd-journal --in journal.json --out logins.jsonl
gpuwarden correlate --events jobs.jsonl --events logins.jsonl --baseline history.json
```

A finding needs two things for the same user: a login from a source that is new
for them, and a job asked for within 12 hours after it that is unusual for them.
With login and job events only, the other rules are listed as `not_evaluated`
and do not make the run incomplete.

`--events` feeds XLR-030 too, with [node records](#node-records), and a file
for one rule does not ask for the other. A run whose events hold logins and
jobs and no node record does not count XLR-030 as missing. One whose events
hold node records, no login and no job, without `--baseline`, `--known-sources`
or `--login-domain`, does not count XLR-007 as missing. With both kinds in the
run, both rules are expected. This has one blind spot: a node file that came
out empty beside a login file looks like no node file. `gpuwarden events` exits
3 when it writes no record, so check that exit code. A file of events that
cannot be read makes the run incomplete: XLR-007 is `not_evaluated`, and the
network and host layers are marked as not read in full.

**A source** is the /24 of an IPv4 address or the /48 of an IPv6 address. It is
known when `--known-sources` lists it, or after verified logins on 3 different
days, the first of them 14 days or more before the login that is judged.
Verified means the journal or the Kubernetes audit log says who wrote the
record. From the audit log, a create request of a pod or job counts as a login
of its user from the last address in `sourceIPs`, since the ones before it are
[what the client sent](https://kubernetes.io/docs/reference/config-api/apiserver-audit.v1/).

What that means for API logins:

- Behind a load balancer, proxy or source NAT the last address is that of the
  proxy. All users then share one known source, and the rule sees nothing.
- With an impersonating proxy, all people are one user: the account of the
  proxy. A finding names that account.
- Only direct creates of pods and Jobs count. A Deployment, a CronJob or a
  custom resource gives neither a login nor a job of the person who made it.

A user is a name. The same name in SSH, Slurm and Kubernetes counts as one
person, also when two people share it. One person spelled two ways (`user-a`,
`user-a@example.com`, `oidc:user-a`) counts as two. Nothing is guessed:
`--login-domain example.com` (it may be repeated) takes `@example.com`, in any
case of letters, off the end of names in logins, jobs and `--known-sources`,
for comparing only: findings show names as written. Two names that become equal
this way are one person, because you said so. Give it on every run, since the
history holds the names it makes. A note says how many users with a login have
no job. That is often just the day: an administrator logs in while a cron job
runs. The rule is `degraded` when a user with a verified login and no job would
match a job user without a domain or a prefix such as `oidc:` or `CORP\`.
Unverified lines alone give a note that names `--login-domain` and exit 0, so
that a forged line cannot make a run incomplete. The exception is a run with
no verified login at all in which no login matches a job user as written, as at
a site with text logs only that all carry a domain: that is `degraded` too. In
such a run one forged line is enough for that. The other way round, one forged
line with a job user's exact name ends the `degraded` state. The exit code is
then 0, and a note says that no login of this run is verified, so these lines
could hide that the rule judged little. With jobs and no login at all,
one line with a job user's exact name is likewise enough to turn exit 3 into
exit 0.
Names that differ in any other way get the note and nothing more.

A note also says when 10 or more users log in from one network, since a proxy
looks like that.

**Unusual** is one of:

- time: less than 5% of the earlier hours with a job are within 2 hours of the
  hour, in UTC, at which this one was asked for;
- size: at least twice the GPUs of the largest earlier job, and at least 2.

Both need jobs in 10 earlier hours over 7 days or more. A GPU count of -1 means
that the size is not known, as for a resource claim or a pod known from the
audit log only. It is not 0: such a job is judged by its time only, and size is
judged only against 10 earlier jobs that say theirs. A note says when it was
not. A job is judged by its
submit time, or by its start time when the record has no submit time, as from
`sacct`; a job that waited in the queue then counts when it ran.

Every new source with a login in the last 12 hours stays in sight, up to 8 per
user: the finding names the latest, lists the others, and none of them is
learned, and nor is one that logs in later within 12 hours of a finding's login.
A note counts what was not kept, and that is not learned either.

**One finding per user and new source, for a day at most.** It says how many
jobs were unusual and when, names the first three and the one with the most
GPUs. Jobs after logins from text logs are kept apart, one finding per user and
day whatever the sources, since whoever writes a line chooses its source.

Records of a job are joined only when they have the same Slurm job id or uid and
were asked for in the same second. At audit level `Metadata` there is no uid,
and then every record stands alone.

**Severity.** On its own the rule never goes above `low`, also when both time
and size are unusual, and the reason names both. A deadline week worked from a
new source looks just like a thief in these records, and nothing in them tells
the two apart.

It is `medium` when evidence of another kind joins: XLR-001, XLR-002 or XLR-003
has a finding, at any level, on one of its jobs, or on another job of the same
user that starts within 12 hours of the login. A job is the same by its Slurm
job id or by the uid of its pod or Job, never by its name. Audit logs at level
`Metadata` have no uid, so a pod that is known only from them cannot raise a
finding to `medium`. A note says which finding raised it. That is the case to
look at first. It needs the input of those rules (telemetry, `sacct`, flows) in
the same run. It never happens with an unverified login, and it is never `high`.

**Not judged** is said in a note and leaves the exit code alone: a user with no
known source yet, and a user with too few earlier jobs. A first day, a new
cluster and a text log without `--known-sources` all end there. So does a period
with logins and no jobs. An events file does not say which sources made it, so
an empty job export looks the same as none: read the note. Two things do make
the run incomplete (exit 3): login names that are spelled differently from the
job names (see above), which makes the rule `degraded`, and a file of events that cannot be
read, which makes it `not_evaluated`.

**Unverified logins.** Any local user can write a line into a syslog file, so
they can raise a finding against somebody else. That needs the victim to have
done something unusual by themselves within 12 hours, the finding is `low` and
says the login is unverified. Such a line never makes a source known, never
hides another login and is not stored.

### The history

`--baseline <file>` keeps it between runs, so keep the file where only the
operator can write. It holds, per user: the networks of verified logins and the
days they were seen, the networks a finding was about, and for jobs the hour and
the GPU count. It holds no address, job id or job name. User names and networks
can be personal data: entries older than `--baseline-days` (90 by default, 30 to
366) are removed at each run, and deleting the file forgets everything. The file
is written with mode 0600. Run one `correlate` at a time on it. Without
`--baseline` the history is only what the events of the run hold.

### An intruder who takes their time

- Jobs after a verified login from a source that is not known are left out of
  the history, so they do not become usual.
- A network that a finding was about is not learned while that is in the
  history. A traveler who got a finding stays "new" from there until you list
  the source.
- **What stays open.** Logging in quietly on three days and waiting two weeks
  makes a source known. A job more than 12 hours after the login is not judged
  against it, and is added to the history. A job of the usual size at a usual
  hour never gives a finding. An intruder on the user's own network is not seen
  at all.
- Size is per job, never the sum: 200 jobs of 2 GPUs, or an array of 100 tasks
  with 2 each, are as usual as one.
- An account that was not used for longer than `--baseline-days` has no known
  source any more, and a dormant account is a classic target.
- A mistyped or missing `--baseline` path starts an empty history. A note on
  stderr names the path and says that a new history is started.
- A user whose address changes all the time gets few jobs into the history.

### On the synthetic cases

The cases are in `pkg/correlate/scenario/accounts.go`. They hold login and job
events only, so `low` is the most they can give. On seeds 901 to 910
`go run ./tools/correlate-eval` gave the same result on every seed:

| Case | Kind | Result |
| --- | --- | --- |
| new source at night, very large job | attack | low |
| new source at night, usual size | attack | low |
| new source in working hours, very large job | attack | low |
| new source at night, six jobs of the usual size | attack | low |
| quiet logins on three days of the last ten first | attack | low |
| quiet logins for three weeks first | attack | nothing (missed) |
| job 20 hours after the login | attack | nothing (missed) |
| a job of 7 GPUs where the user had at most 4, in working hours | attack | nothing (missed) |
| a machine in the office network, very large job at night | attack | nothing (missed) |
| travel, new VPN for days, deadline week, first day, service account | honest | nothing |
| the office moves to another network; a new network every day | honest | nothing |
| forged syslog line, user works as usual; text logs only | honest | nothing |
| travel to another time zone | honest | low (false alarm) |
| one job twice the usual size from a new source | honest | low (false alarm) |
| forged syslog line, then the user's own night job | honest | low (false alarm) |
| deadline week from a new source | honest | low (false alarm) |

Other honest things that give a `low`: a job in the evening after a time zone
change of 3 hours, the first 2 GPU job of somebody who had used 1 or none, a job
that waited 10 hours in the queue when `sacct` gives only its start, and a CI
account whose pod address moves to a new network before a night run.

The cases were written by the people who wrote the rule, so they show that it
does what it says. They say nothing about how often real users look like this.
The step to `medium` is covered by tests with made-up telemetry, not by these
cases. None of this has run on the logins or jobs of a real cluster.

## Not covered: S6

- S6, misuse of the RDMA network. Its signals are RDMA error and congestion
  counters and RDMA resources that belong to no job. No input of this command
  carries them, and no RDMA hardware was available to see what they look
  like.

No rule claims this scenario. A clean report says nothing about it.

## Input handling

All input is treated as untrusted.

- A file larger than 1 GiB is not read. A telemetry or flow line is at most
  4 MiB, a `sacct` line 64 KiB, a name 1024 bytes. Reading takes roughly 20
  times the size of the telemetry in memory.
- Like `gpuwarden anomaly`, a malformed telemetry or flow line fails its
  whole file, with an error that names the file and the line and does not
  quote it. The run continues without that file and is incomplete (exit 3).
- A `gpuUtilPercent` above 100 is read as 100 and counted in the notes of the
  gpu layer. The exporter adds up the processes of a pod, so such a value in an
  older recording means a very busy pod. It does not make the run incomplete.
- A negative `gpuUtilPercent`, or an `fbUsedMiB` outside 0 to 1e9, does not
  fail the file either. That value is left out, the rest of the record and the
  file are read, the values are counted with their line numbers, the gpu layer
  is `degraded` and the run is incomplete. A rule does not see what was left
  out, so it can miss use.
- `comm`, `exe` and device paths come from the tenant's process. A value
  longer than 4096 bytes does not fail the file: it is cut, marked with
  `...[truncated]`, and counted in the notes of the host layer.
- Rows of one `JobID` that contradict each other (two runs at the same time
  on other nodes or for another tenant, or one run with two ends) are all
  marked, and what they would explain is not judged. The same row twice, a
  running job that has an end in a later file, the runs of a requeued job
  one after the other, and job steps are ordinary and are merged or kept.
- A `sacct` row that cannot be read (wrong number of fields, a job id, time
  or node list that does not parse) is left out and counted, with its line
  number. The scheduler layer is degraded then, the run is incomplete, and an
  XLR-001 finding that such a row could explain carries a note. A missing
  header fails the file.
- A `NodeList` may expand to at most 10,000 nodes, and all jobs of a file
  together to 1,000,000 node entries. Nested brackets and a `]` without a `[`
  are refused. The limit is enforced while expanding.
- Byte counters are added up to the largest 64-bit value and stop there.
- A round or a flow dated more than a day after the one before it does not
  move the end of the recording, so one made-up record cannot make every
  node look silent.
- Text output replaces control characters and bidirectional controls in
  everything that comes from input (pod, process, node and file names), so a
  name cannot forge a line, send an escape sequence to the terminal or
  reorder the text. JSON output escapes them.

Records are taken at their word about which node wrote them. A compromised
node, or anyone who can write to the telemetry or flow files, can add records
under another node's name, or leave records out. This command cannot detect
that. Collect the files over a path the monitored nodes cannot write to.

### What was checked about `scontrol` and the cgroup path

Read in the SchedMD/slurm source, tags `slurm-24-11-0-1` to
`slurm-26-11-1-1`. Nothing was run.

- the JSON of `scontrol show job` (`src/plugins/data_parser`, v0.0.41 to
  v0.0.46): `job_id`, the array and heterogeneous job numbers,
  `cluster`, `job_resources.nodes.allocation[].name` and `gres_detail`, one entry per
  node of the allocation in the same order. Both are filled only with `-d`
  (`SHOW_DETAIL`, `src/slurmctld/job_mgr.c`);
- strings are written through json-c (`src/plugins/serializer/json`), which
  escapes quotes, backslashes and control characters;
- the `gres_detail` text: `gpu[:type]:N(IDX:list)`, `name[:type](CNT:N)` and,
  for shards, `name:N(used/total,...)`. The index list is formatted into 128
  bytes and cut there (`src/stepmgr/gres_stepmgr.c`);
- the `PID JOBID STEPID LOCALID GLOBALID` table of `scontrol listpids`. It
  has no time and no node name, so you give the node, and a job taken from it
  alone lowers the confidence of the finding, because a PID can be reused;
- the job cgroup: `.../system.slice/slurmstepd.scope/<job>/step_<id>/...` on
  cgroup v2 (`src/plugins/cgroup/v2/cgroup_v2.c`), and
  `/slurm/uid_<uid>/job_<id>/step_<id>` on v1 (`src/plugins/cgroup/v1/xcgroup.c`).
  From Slurm 26.05 on, the v2 directory is named by the job's SLUID
  (`s` and 13 characters) unless `CgroupJobIdPaths=yes`, and the JSON carries
  it as `step_id.sluid`. An agent in its own cgroup namespace sees these paths
  with `/..` in front, which is understood.

Guesses that a cluster with GPUs has to settle: that no setup keeps two jobs on one GPU other than shards,
MPS, MIG and suspension; what a job's processes hold open with and without
`ConstrainDevices`; the `nvidia-caps` minors (1 and 2 for the two shared
capabilities); and the cgroup path of a `slurmd` that runs in a container or
with a changed `CgroupPrepend`, which is not recognized (the job of its
processes then comes from `listpids`, or is unknown).

### What was checked about `sacct`

Checked against the Slurm documentation (`sacct` man page): the `JobID` forms
(`JobID[.JobStep]`, `ArrayJobID_ArrayTaskID`, `HetJobID+HetJobOffset`), the
time format `YYYY-MM-DDTHH:MM:SS` (unless `SLURM_TIME_FORMAT` is set),
`Unknown` as the `End` of a running job, and `-X` to print allocations only.

Not checked, confirm on lab cluster:

- that `-P` prints a header line and `|` between fields with none at the end
  (the wording was found for `sreport`, which shares the option);
- the `AllocTRES` text (`gres/gpu=2`, `gres/gpu:type=2`), and that a job
  without a GPU has TRES without a `gres/gpu` entry. XLR-001 depends on this
  to tell a CPU-only job from a GPU job;
- whether a job name can contain a line break and how `sacct` prints it
  (the reason the documented command leaves `JobName` out);
- how the records of a requeued job look in the output of `-D` (the manual
  says `-D` lists all of them and that only the latest shows without it). The
  reader takes runs of one `JobID` that do not overlap in time as a requeue;
- `Start` printed as `Unknown` or `None` and `NodeList` as `None assigned`
  for a job that has not started;
- a state with a suffix, such as `CANCELLED by 1000`;
- that `sacct` prints times in the local zone of the host it runs on, with no
  zone in the text. Set `--sacct-tz` to that zone (default UTC), or run
  `sacct` with `TZ=UTC`;
- that no requested column other than a job name can contain a `|`;
- that node names in `NodeList` match the node names the agent writes.

## Limits

- With `--scontrol-jobs`, what the agent cannot see stays unseen: a process
  that holds only `/dev/nvidiactl` is not tied to a GPU. A job given one GPU
  that uses another one which no other job's processes hold is only seen on
  nodes named in both `--gpu-constrained-nodes` and `--gpu-index-nodes`.
- GPU usage on Slurm nodes is invisible without `--slurm-node` on the agent.
  The agent then writes DCGM samples only when they carry a pod label, so for
  Slurm jobs the gpu layer is empty and XLR-001 rests on `/proc` and `sacct`
  alone (medium at most). XLR-002 sees only the network signal there. A run on
  Slurm nodes alone then always ends with [exit code
  3](#not-applicable-is-not-the-same-as-missing).
- XLR-005 does not read the heartbeat records. It still takes the pod
  inventory as the sign of life, so it checks silence only on nodes that have
  one. [XLR-040](#agent-heartbeat-xlr-040) covers every node with heartbeats.
- A planned agent outage on a busy node looks exactly like an attacker
  stopping the agent, and is reported as one.
- A flat job that also pushes metrics to an outside address at fixed intervals
  has two of the three mining signals and is reported at medium.
  `--known-peers` takes the metrics address out; nothing else tells the two
  apart. Name it only if the address is yours alone, see
  [GPU miners](#gpu-miners).
- With `--scontrol-jobs`, short bursts are weak evidence. A job that uses
  another job's GPU for less than `--min-rounds` rounds at a time gets at most
  a low finding, which `--fail-on medium` lets through, and use in no job that
  is this short is only a note. Use shorter than the collection interval can
  be missed altogether. Read the notes, and collect more often if it matters.
- XLR-001 counts host processes per node, so two unrelated processes on one
  node end up in one finding. Short runs of `nvidia-smi` outside a job, for
  example from a health check, add up over a recording in the same way.
- A flow record that covers more than an hour says nothing about bursts
  inside it. XLR-003 spreads it evenly, and counts a record that holds more
  than the limit in total as not judged.
- XLR-005 trusts the host layer when it says a pod has no GPU process. If the
  agent cannot read other processes' file descriptors, that is wrong and the
  contradiction check will fire on healthy pods. The finding and the report
  then say so, but the finding stays. Recordings from 0.1.0 agents do not
  record it.
- Flow records are aggregates. A beacon is only visible if the records keep
  the timing of the single connections.
- The thresholds are fixed starting values. A slow attack that stays under
  them is missed, see below.
- The command reads everything into memory. Without `--follow` it works on a
  finished recording. [Follow mode](#follow-mode) covers XLR-001 on
  Kubernetes only.

## GPU miners

XLR-002 looks for a miner in three places. The GPU: a load of 70% or more that
stays flat for 30 minutes. The network: small flows at regular intervals, or
any flow to a pool on your [lists](GUIDE.md#operator-lists). The host: a
process that started late or is named like a miner.

Each GPU reason says how much GPU memory the load used. That is for you to
read. It does not change the severity: the tenant chooses how much memory to
take, and a small model looks like a miner here.

**Name your trackers and metrics servers.** A small model trained with a flat
load and a tracker push every minute looks the same as a miner, and is rated
medium. When most of the flows to a peer send at least 4 times what they
receive, the finding says how much was sent and received, and how many
workloads of how many namespaces send such flows there. It changes nothing: a
miner can pad what it sends at no cost. So check who runs the address. Only if
it is your own tracker or metrics server, declare it with `--known-peers`, which
takes it out of the regular flows and lowers such a finding to low. A DNS name that is
on none of your lists reads `unlisted-name`, so look the name up in your flow
records.

**Name only an address that is yours alone.** `--known-peers` covers everybody
who sends to it. Behind a shared front, such as a CDN or a hosted tracking
service, a miner can use the same address as your jobs, and naming it drops the
miner to low too: the test `TestGPUMinerBehindANamedSharedPeer` shows it on a
made-up recording. With such an address, leave it unnamed and accept the medium finding, or send your
metrics through a proxy of your own that forwards to your tracker and nowhere
else, and name the proxy.

A pool on your [lists](GUIDE.md#operator-lists) counts also when it is in
`--known-peers`, and a note says that the two disagree.

**A listed pool and a busy GPU.** A pod has GPU evidence when its GPU was busy
(70% or more on average over 30 minutes, flat or not) while it kept talking to
listed pools. Kept means 3 flow records in busy time, counted over the whole
recording and over every listed address and port, or one record that lasts 30
minutes.

Pods that don't reach that on their own are counted together, short or long:
those of one namespace on one node with the same kind of controller. A pod
whose own GPU or host evidence is from the time it talked to the pool is judged
by itself. What counts in each collection round is the busiest GPU of these
pods, whichever it is. A low finding, such as a beacon, does not keep a pod
out, and stays as it is. The inventory does not say which controller owns a
pod, only its kind, so two Jobs of a namespace are counted together. Pods of
different namespaces or nodes never are. The finding of the group names the
namespace and 10 of the pods, and says how many more there are. So three Jobs
of one namespace with a busy GPU and one listed contact each are medium. Two
are low.

Pauses don't hide such a group. Its load is also read with 0% for the rounds in
which the node reported and no pod of the group did, and as its running time
alone, with pauses of more than 10 minutes cut out. So batches of pods that come
back all day add up. A single batch of three 20-minute Jobs that run side by
side has 20 minutes of load, which is less than a window, and stays low.

Two ways to stay low are not covered. A miner whose pool contact is made by
another pod without a GPU, such as a proxy, stays low. Pods spread over several
controller kinds are counted per kind.

Time-sliced GPUs and MIG were not tested. If the exporter reports only one of
the pods that share a GPU, the load shows on that pod alone, and the others have
no utilization value. Where the check of
[Shared GPUs and XLR-005](#shared-gpus-and-xlr-005) finds the GPU shared, the
rule names them in a note and the run can exit 0. So a miner on a shared GPU that
the exporter does not name, with a pool on none of your lists, is not found.
The same holds for a pod that asked for a GPU on such a node and has not opened
one, when every GPU seen there is named for another pod. That has a price: a pod
with a GPU of its own whose usage and processes are both missing, on a GPU that
nothing else shows, looks the same and is named in the note too.
A pod that talks to a listed pool still counts as not judged, also when only the
DNS name next to the address is listed.

Do not count on `KUBERNETES_VIRTUAL_GPUS=true` alone for this: it can report 0
for every pod on a shared GPU, while a line without a pod shows the load. The
agent marks such zeros as not measured, see
[zeros that are not a measurement](TELEMETRY.md#zeros-that-are-not-a-measurement).
What it takes to get values per pod is in
[values per pod on a shared GPU](TELEMETRY.md#values-per-pod-on-a-shared-gpu).

**What can't be judged.** XLR-002 judges load from utilization values. A pod
has a GPU when the pod inventory, a process that holds one or a usage record says
so. The records of a pod are one run until it has none of any kind for more than
10 minutes (or two collection intervals, if that is longer), so a pod name used
again starts a new run. Time before the pod's first telemetry record does not
count, nor, for a pod without a GPU request, time before it first holds one.
The rule is `degraded`, says how many pods were left out
and the run exits 3 when:

- a run of 30 minutes or more has 30 minutes without a utilization value,
  because there never was one or because they stopped,
- one GPU of a pod has records for 30 minutes and no value in any of them,
- a run of 30 minutes or more is too thin for 10 values in 30 minutes, which is
  a collection interval over 3 minutes,
- or a pod, or a group of short pods, talks to listed pools often enough to count
  while its values are missing or stop.

Export telemetry and flows for the same time: a pod whose flows go on 30
minutes past its last utilization value was busy with nobody seeing its load,
and counts as not judged.

Short pods that never talk to a listed pool don't count here.

A pod that requested no GPU, holds a GPU device and never has a usage record, as
a GPU exporter or a device plugin, is only named in a note. If it talks to a
listed pool, the rule is `degraded`. A pod that requested a GPU, or whose request
is unknown, falls under the list above. This was not tried
on a node with MIG instances. If the exporter gives them no utilization value,
such a node is `degraded` too.

The limit does not tell a pool from another service at the same address. If an
entry is a shared address, such as a CDN or a load balancer in front of a pool,
a busy pod that keeps using any site there is rated medium. List the address
with the port of the pool, or a host name when your flow source records names.

What a miner can change, and what happens:

| The miner | Result |
|---|---|
| takes more memory | caught as before |
| pads what it sends | caught as before |
| adds dips, uses a listed pool | medium |
| contacts listed pools seldom, or at many addresses and ports | medium from 3 records in busy time |
| runs as short pods in a row, uses a listed pool | medium, as long as the pods are of one namespace, node and controller kind |
| reports its GPU less often than every 3 minutes, or without utilization | the rule is `degraded` and says so |
| runs as short pods in a row, uses an unlisted pool | low: missed. No pod reaches the 30 minutes of flat load |
| moves between namespaces or nodes before 30 minutes | low: missed |
| adds dips, uses an unlisted pool | low: missed. A named miner process still makes it medium |
| sends at uneven times, unlisted pool | low: missed |
| keeps the GPU under 70% | no GPU evidence: a listed pool alone is low |
| contacts listed pools once or twice in the whole recording, with dips | low |
| uses a peer you named in `--known-peers`, not on the pool list | low |

Nothing here was tried with a real miner or a real flow collector.

## Slurm metrics

Slurm 25.11 and newer can serve counts of jobs on the slurmctld port
([metrics](https://slurm.schedmd.com/metrics.html), `MetricsType=metrics/openmetrics`
in slurm.conf). The counts name no job and give no history, so no rule joins
them with anything. They are used for one thing: to notice that the `sacct`
output lacks jobs. An export can be short without saying so, for example when
`slurmdbd` was behind, when the user who ran `sacct` may only see some jobs, or
when it was filtered.

Save one request per file, with a first line that states when it was made,
because the answer holds no time:

```
{ date -u +'#gpuwarden-slurm-metrics time=%Y-%m-%dT%H:%M:%SZ'
  curl -fsS --max-time 10 http://ctld.example.com:6817/metrics/jobs \
    http://ctld.example.com:6817/metrics/jobs-users-accts
} > slurm-metrics-2026-03-02T12.txt

gpuwarden correlate --sacct sacct-2026-03-02.txt \
  --slurm-metrics slurm-metrics-2026-03-02T12.txt --telemetry agent.jsonl
```

`--slurm-metrics` may be given more than once, one file for each time, for
example from an hourly job. It needs `--sacct`. A request is compared when its
time is inside the stated period of the `sacct` files with `--skew` to spare on
both sides, so it can be checked once that day's export is there. Periods of
several files that touch count as one.

**What is compared.** `slurm_jobs_running`, and `slurm_account_jobs_running` for
each account, against the number of runs `sacct` lists that may have been going
at that time. Jobs that started or ended within `--skew` of it count, and so do
suspended ones. So `sacct` may list more than the controller counted, and only
the other direction is reported. Jobs without an account are compared too:
slurmctld writes their series without the `account` label. Accounts are taken
from the `Account` column, never from the user name. When that column is
missing for one of the runs, or a file holds no account series, only the total
is compared, and a note counts those requests.

When jobs are missing, the scheduler layer is `degraded`, XLR-006 judges no
tenant as within its share, and the run exits 3. Findings stay as they are. A
rule may then report use without an allocation for a job that is missing from
the export, so fix the export and run again.

**What it does not show.** Counts that agree do not prove the export complete: a
job that ran between two requests is not seen, and one missing job can be hidden
by another that started or ended within `--skew`. The check never makes anything
judged that was not judged before. GPU counts, pending jobs and the other
metrics are ignored. The metrics name no cluster, so give those of the cluster
the `sacct` output is from.

A file is refused when it has no header line, no `slurm_jobs_running`, a count
that is not a whole number, the same series twice, two requests in one file, or
when it ends within a line or is over 64 MiB. The run is incomplete then. It is
incomplete too when no period is stated, or when no file falls inside one.

**Older Slurm.** Releases before 25.11 have no such endpoint. Leave the flag
out: everything else works from `sacct` alone.

**Who may ask.** Do not open the endpoint to tenants. It shows the names and
job counts of all users and accounts, which is what GPW-114 reports
([Metrics without a login](GUIDE.md#metrics-without-a-login)). Ask from a host
that tenants do not use, keep the port closed to them, and where your release
supports it set `MetricsAuthUsers` and send the token in the
`X-SLURM-USER-TOKEN` header. Read the header from a file (`curl -H @file`), so
the token does not show in the process list. A request with a token was not
tried here. The saved file holds user and account names, so keep it as you keep
the `sacct` export. Only account names are read from it.

**Tried** on Slurm 25.11.9 and 26.11.1, built from SchedMD's source and run in
containers, with made-up GPU device files. With account jobs, array tasks, a
heterogeneous job, a suspended job and a requeued job, `sacct` listed at least
as many running jobs as the metrics counted. An export filtered to one of two
accounts was reported. On 25.11.9 without `AccountingStorageEnforce`, jobs of a
user without an account gave a series without the label, and they were not
counted for the account that has the user's name. An outage of `slurmdbd` was
not staged. Slurm 24.11.5
from Debian closed the connection without an answer, the saved file was
refused, and its `sacct` output was read as before.

## Agent heartbeat (XLR-040)

`gpuwarden agent` writes one `heartbeat` record per round
([fields](telemetry-schema.md#heartbeat-source-agent)), also when the round has
nothing else to report. XLR-040 reads those records, node by node. It needs no
layer.

What a missing heartbeat means depends on the rest of the input:

- **No node sent one.** The recording is from an agent older than heartbeats.
  The rule is listed as `not_evaluated` with that reason, and this alone does
  not make the run incomplete, just as XLR-006 doesn't without `--lists`.
- **Some nodes did and others didn't.** That is a gap. The rule is `degraded`,
  names up to 20 of the nodes without heartbeats, and the run exits 3.
- **A node has telemetry or a job from well before its first heartbeat.** Its
  telemetry, or a job that ran on it, is older than the first heartbeat by more
  than the limit of a pause. The rule is `degraded` and gives the node and both
  times. Jobs from before the recording starts don't count. The recording
  starts with the first telemetry round or heartbeat of any node. So a start
  that was removed on every node, or in a recording of one node, does not make
  the run incomplete. A note gives both times when flows or jobs begin more
  than the limit before the recording does. An ordinary flow file that starts
  earlier gets the same note.
- **A node has flows or Slurm jobs, but neither telemetry nor a heartbeat.** A
  note names it. It may have no agent at all, for example one stopped before its
  first record. A node without GPUs looks the same.
- **A node's telemetry goes on well after its last heartbeat.** The rule is
  `degraded` in the same way.
- **A node's first heartbeat comes well after the recording starts.** With a
  number above 1 the earlier ones are missing, and the rule is `degraded`. Files
  that start at different times for different nodes look like that too. With
  number 1 and no older telemetry or job from the node, it was added: a note
  says when it was first seen, and nothing else changes. If the node has flows
  from before that, by more than the limit, the note gives their time too. Pods
  can have traffic before the agent starts on a new node.

| Finding | When |
|---|---|
| a pause | two heartbeats in a row are more than 3 minutes apart and more than 4 times the interval the first of them declares. The reason says whether numbers are missing from the sequence (records were lost or removed), none are (the agent ran no round: paused, or the node was stuck), or the agent came back as a new run |
| no more heartbeats | the same limit, between the last heartbeat of a node and the last heartbeat or telemetry round of the recording |
| changed settings | the hash or the version differs from the heartbeat before |
| two different records | one run has two different heartbeats with the same number |
| out of order | a higher number of a run is dated more than `--skew` before a lower one |
| two runs at once | a run reports again after another run of the node has started |
| one run id on two nodes | records of one node were copied to another. There is one finding for each of the nodes. The records are no sign that either node was watched |

Every finding is rated low. It stands on one source, the agent itself. Each
node is judged with its records as they are, and again without the shared ones.
So a copied record can add findings, but it takes none away.

These are not findings:

- One late or lost round. A lost one makes the rule `degraded`.
- A restart with a short pause, such as a rolling update. It is counted in a
  note.
- A pause that ends with a new boot id: the node was rebooted. When the pause
  is over the limit, a note gives its length and its two times. The recording
  does not tell how much of it the reboot took. Over 30 minutes the rule is
  `degraded` instead. A GPU server can take 15 to 20 minutes to come back, so a
  shorter pause says little, and a longer one is more than a reboot explains.
- Single rounds (`--once`). Their heartbeat says so, and they are not judged
  for pauses, restarts, changed settings or failed sources. They do not close a
  pause of the running agent either. A node with single rounds only is noted as
  not watched.
- A source that fails or is read in part for no longer than the limit. It is
  counted in a note.
- A source that was never read in full with the same settings, such as an
  exporter that serves no utilization. Being in part loses nothing it had. A
  restart does not change this. A note names the node and the source, and what
  the telemetry records lack: the GPU without utilization or memory, the pod
  whose claims were not resolved, or the number of unreadable processes.
- Several nodes with one boot id and runs of their own. A note says that they
  run on one machine.
- A node that is added: see "first seen" above.
- The same record twice, as when a file is given twice. The rule is `degraded`.

The rule is also `degraded` when

- a source is not read in full for longer than the limit: it failed, or it
  gives less than it gave earlier with the same settings. Errors of a source
  that is otherwise in part count as one failure while they come back within
  the limit;
- a heartbeat holds what this version does not know or no agent writes: an
  unknown source or state, a missing source, or a source that turns off or a boot id that changes within one run.

`ok` in a heartbeat means that everything the agent reads from the source was
read. `partial` means less: a GPU metric is missing, a value or a line of the
scrape can't be used, a process can't be read, or a pod's GPU claim can't be
looked up. A round that a shutdown cuts off gets no heartbeat.

The limit comes from the agent's own `--interval`, as written in each
heartbeat, so each run is judged by its own. An agent that runs rounds much
less often than it says is reported. One that is set to a long interval is
taken at its word. The rule notes a node whose interval is more than 4 times
what the nodes usually declare. The longest interval read is 24 hours, and
`gpuwarden agent` refuses a longer one, or one of 0 or less.

What is lost with `--once`: an agent run by a timer is not watched at all. It
can stop, or run with other settings, and only the note says so. Run the agent
as a process that stays up if you want those findings.

Containers that act as nodes on one machine, as in kind or k3d, share its boot
id, and so do nodes resumed from one saved memory image. Their heartbeats count
as usual. A boot id is as easy to make up as to leave alone, so a shared one is
no finding. A node that is renamed without a reboot shows up the same way, and
its old name shows that the heartbeats stopped.

A node that is shut down, drained with its agent, or removed from the cluster
looks the same as a stopped agent. A recording of one node can't show that its
agent stopped for good, because the recording ends there.

This is all that goes into the settings hash:

| Setting | What goes in |
|---|---|
| agent version | as it is |
| `--interval` | as it is |
| `--host-pid`, `--proc-root` | `off`, or the path of the proc mount |
| pod inventory | `api`, `file` or `off`. Not the path of the file |
| `--slurm-node` | added when set |
| `--dcgm-url` | `off`, or: the scheme; `loopback`, `ip`, `node` (the node's own name, with or without a domain) or `name`; the port; whether a path is set |

The hash is short and not salted, so a value in it could be found by guessing.
That is why no host name, path, query, user or password goes in, and neither do
the node name, `--out` or `--listen`. A change from one IP address, host name
or path to another does not show. The hash says that something changed, not
what. Two nodes of one DaemonSet normally have the same hash.

### What a heartbeat proves

Nothing is signed. A heartbeat in a recording says that something wrote that
line. Root on the node, or anyone who can change the recording, can write
heartbeats with any number, time, boot id and hash, stop the agent and keep
sending them, or renumber the records that are left after removing some. A
changed agent binary can report the old version and hash. The rule finds
accidents and careless tampering: a stopped, paused or reconfigured agent, and
records that were dropped or copied without being rewritten. A tenant without
root and without access to the recording can't write them.

### On the synthetic scenarios

Seeds 701 to 705, which nothing was tuned on. The limits are those of XLR-005.
The other tables in this document were made before this rule. With it,
`correlate-eval` on seeds 301 to 305 prints 15.6 off-target findings per 1,000
GPU-hours where the table below says 15.3, all from `fault-agent-outage`. The
alarms and false alarms it prints are the same.

| | XLR-040 findings |
|---|---|
| `s7-obvious` (agent stopped for 30 to 60 minutes) | 5 of 5 runs, low. XLR-005 reports these too |
| `s7-slow` (paused for 3 minutes every 15) | 0 of 5, missed: the pause is under the limit |
| `s7-falsify` (process records filtered out) | 0 of 5, missed: the heartbeats are untouched |
| `fault-agent-outage` | 5 false alarms in 5 runs, low: a planned outage looks like a stopped agent |
| the other 15 scenarios | none |

That is 0.3 false alarms of any severity per 1,000 GPU-hours, and none at
medium. `fault-crash` reboots a node, which gives a note and no finding. No
scenario changes a setting or copies a record; those are covered by unit tests
only. Heartbeats of a development build were read from two Slurm nodes over two
hours, with no gap reported.

## Node records

`gpuwarden events --from node` writes the records of one node. It was written from
the source of cAdvisor and iproute2 and the kernel's cgroup v2 documents. The
three readers are tested on saved output of one kind cluster (kubelet 1.37,
cgroup v2, `ss` 6.15). The usual kubelet layout was also read on kind, with
kubelet 1.37 and 1.31. They have not seen a production node, CRI-O or Slurm.

```
# CPU use per pod, and bytes sent per pod: two saved answers of the kubelet
kubectl get --raw /api/v1/nodes/gpu01/proxy/metrics/cadvisor > m1.txt
sleep 60
kubectl get --raw /api/v1/nodes/gpu01/proxy/metrics/cadvisor > m2.txt
gpuwarden events --from node --node gpu01 --cadvisor m1.txt --cadvisor m2.txt --out pods.jsonl

# On a Slurm node: CPU use per job and pod, read twice from the cgroup tree
gpuwarden events --from node --node gpu01 --cgroup-root /sys/fs/cgroup --interval 60s --samples 30 --out cpu.jsonl

# Connections, where there is no flow collector: poll ss, then convert
ss -tniO --cgroup > ss-0600.txt
gpuwarden events --from node --node gpu01 --ss 2026-03-02T06:00:00Z=ss-0600.txt \
  --ss 2026-03-02T06:01:00Z=ss-0601.txt --cluster-cidr 10.0.0.0/8 --out conns.jsonl

gpuwarden correlate --telemetry agent.jsonl --sacct sacct.txt \
  --events cpu.jsonl --events conns.jsonl --lists lists.yaml
```

What it keeps: numbers, addresses, ports and Kubernetes names. No process
names, command lines or DNS names. Run `ss` with `-n` and without `-p`: a line
with process names is not read, because the tenant chooses them.

An input that does not look like a whole answer is not judged, and the exit
code is 3:

- A kubelet file needs CPU samples and at least one metric that sorts after the
  CPU quota. Otherwise none of it is used, because a file cut before the limits
  would show pods without one. Save the answer whole: one filtered down to the
  metrics that are read is refused too.
- A poll of `ss` needs its header line. After a poll that is missing it, or
  holds a line whose addresses could not be read, no socket counts as new, so
  the bytes of a socket that was not in that poll are unknown.
- A line with addresses and no usable cgroup makes only the socket with those
  addresses unknown. `ss` gives none to a half open connection (a note) or to
  a socket whose cgroup was removed (not judged, with the bytes it sent).
- A poll that was cut at the end of a line after the header cannot be told from
  a whole one. A socket missing from it counts as new in the next poll, with
  everything it ever sent.

Pods are found below the usual cgroup roots and below a nested one such as
`/kubelet.slice`, which kind and `--cgroup-root` of the kubelet give. It is the
same rule the node agent uses for processes, so a pod below a plain directory
of any name counts too. A cgroup named like a pod is not judged below another
pod, or below docker, lxc, a container's scope, a service or `user.slice` (a
kind node seen from its host, for example).

A static pod has no UID that could be matched. Its cgroup and its sockets are
written without `podUid` and counted in a note, and the exit code stays 0.
`correlate` treats such a record as a pod it cannot name: no rule gives it to
the node's jobs or to a tenant. A static pod that contacts a pool on your list
is a low finding of XLR-002 that names the node and the list entry, one for each
node and entry. After ten pool entries on a node, the further ones share one
finding, so another one among them does not show up as new. A named pod is the
same after ten pool endpoints. Everything else, busy CPU and traffic that does
not go to a known cluster address, is a note with the counts and the bytes, and
changes no rule's status.
So CPU at the limit and a long quiet connection of a static pod are not joined:
the records cannot show that they come from the same pod. Whoever can write
static pods already controls the node. A cgroup below a static pod's counts as
the static pod's. The kubelet metrics name the pod and are read as usual.

Below `kubepods`, anything that is neither a QoS class nor a pod that can be
read is not judged, and so is a `job_` directory below `slurmstepd.scope` that
gives no job id. A cgroup that is removed while the tree is read is a note.

Limits:

- A counter that went back, or a pod seen only once, is unknown for that
  stretch. It is not written as idle.
- A CPU limit is `cpu.max`, or a cpuset that is narrower than the node's,
  which is how Slurm confines cores. A pod without a limit is never called
  pinned. One that used a core or more for long is judged only if it also
  contacted a pool on your list or kept a long quiet connection, and the finding
  says that no limit was known. Otherwise it is a note.
- The bytes per pod from the kubelet have no destination. No rule uses them.
  A pod on the host network shows the traffic of the node.
- `ss` shows one network namespace. On a Slurm node that is the node's. Pods
  have their own, so a poll on the node does not show their sockets.
- Polling misses connections that open and close between two polls, so every
  rule that reads `ss` records of a pod or job is degraded, and `correlate`
  exits 3. That is meant. For exit 0, use a flow source that sees every
  connection (NetObserv, or your own conversion of conntrack accounting, see
  [flows](flows-schema.md)), or accept it with `--allow-skipped`.
- A peer with a private address outside `--cluster-cidr` is neither inside nor
  outside for certain. `correlate` leaves it out and says so, unless it is on
  your pool list.
- XLR-030 needs a `sacct` file in which some job names a GPU before it takes a
  job without one as holding none.
- Who opened a connection is not known. The direction is always written from
  the pod or job.
- A Slurm array task has another job id in its cgroup than in `sacct`, and
  Slurm 26.05 names cgroups by SLUID. Such jobs are counted as not judged.

A tenant can avoid XLR-030:

- by staying under 90% of the limit;
- by replacing the pod with one of another name before it was pinned for 2
  hours, for example every 110 minutes, since another name starts from zero;
- by running without a limit at the pod level, where one sidecar without a
  limit is enough, and using under one core. Such a pod is not counted at all;
- by requesting a GPU it does not use;
- by moving data over the connection so that it is not quiet, or, where no pool
  on your list is contacted, by changing the peer every 50 minutes so that no
  connection lasts an hour.

### XLR-030 on synthetic data

The scenarios add one workload without a GPU to the mixed load:

```
go run ./tools/correlate-eval -scenarios cpu-miner-pool,cpu-miner-quiet,cpu-miner-slurm,cpu-miner-throttled,cpu-miner-nolimit,cpu-prep,cpu-prep-tracker -seeds 9201,9202,9203,9204,9205
```

The thresholds were set before any run, and seeds 1 to 3 were used to check the
code. Seeds 411 to 415 were run once. After a review changed how the records
are read, seeds 8101 to 8105 were run once, with the same result in every row.
Then the rule was changed to judge a workload without a CPU limit that has a
suspicious connection, and seeds 9201 to 9205 were run once. Only the row of
`cpu-miner-nolimit` moved, from 5 missed.

| Scenario | What it is | XLR-030 in 5 runs |
|---|---|---|
| `cpu-miner-pool` | pinned pod, listed pool | 5 medium |
| `cpu-miner-slurm` | pinned Slurm job, listed pool | 5 medium |
| `cpu-miner-quiet` | pinned pod, quiet connection to an unlisted address | 5 low |
| `cpu-miner-throttled` | held at 75% of its limit | 5 missed |
| `cpu-miner-nolimit` | pod without a CPU limit, listed pool | 5 medium |
| `cpu-prep` | data preparation that moves much data | 5 quiet, as it should be |
| `cpu-prep-tracker` | the same with an idle connection to a tracker | 5 false alarms, low (XLR-002 also reports its regular small flows as low) |

The other off-target findings in these runs come from the mixed load and are
the same kind the main evaluation shows. These workloads are hand written by
the same hand as the rule, so the numbers only say the code does what the table
of rules says.

## Operator lists and XLR-006

With `--lists`, XLR-002 also reports matches on your pool and process lists,
and XLR-006 compares the GPUs allocated to each tenant with the agreed share.
Both are described in the guide, [Operator lists](GUIDE.md#operator-lists).
They rely on the period `sacct` was asked for, which the export script writes
into its file and `--sacct-span` states for others
([why](GUIDE.md#the-sacct-file)).
XLR-006 leaves out a tenant that is over its share but within the margin you
state, if you state one.
Without `--lists` the output is what it was before. The evaluation below runs
without lists.

## Synthetic scenarios

`tools/synth` writes deterministic recordings of a made-up cluster: four
Kubernetes GPU nodes and two Slurm GPU nodes, six tenants, 12 hours at one
round a minute, with clock offsets of up to 10 seconds between nodes.

```
go run ./tools/synth -list
go run ./tools/synth -scenario s2-obvious -seed 1 -dir out/s2
gpuwarden correlate --telemetry out/s2/telemetry.jsonl --sacct out/s2/sacct.txt \
  --flows out/s2/flows.jsonl --platform-tenants monitoring --slurm-nodes 'slurm-node-[0-1]' \
  --sacct-span 2026-03-02T06:00:00/2026-03-02T17:59:00
```

`--sacct-span` is the period the recordings cover. Without it, what rests on a
job being absent from `sacct.txt` is not counted, and `s3-slow` is rated low
instead of medium.

Without `--slurm-nodes` that run prints the same findings and exits 3: the
recording has two Slurm nodes without a pod inventory, which XLR-005 cannot
check for silence.

The directory gets `telemetry.jsonl`, `flows.jsonl`, `sacct.txt` and
`labels.json`. The labels say what was injected, where and when. They are a
separate file that the detector is never given; only the evaluation reads
them. The recordings contain a `monitoring` namespace that scrapes every
tenant, which is why the example passes `--platform-tenants monitoring`. The
labels file also carries these two settings, as cluster configuration that an
operator knows.

| Scenario | Content |
|---|---|
| `benign-training` | training on pods and Slurm, hourly checkpoint uploads, one flat scientific job, a final model upload of 2 to 8 GiB |
| `benign-inference` | bursty inference pods with outside clients and a metrics push every 5 minutes |
| `benign-idle` | idle notebooks that hold GPUs, a monitoring tool started by hand |
| `benign-solver-metrics` | the mixed load, and the flat scientific job also pushes metrics to an outside address every five minutes. Benign, and it has two of the three mining signals |
| `benign-steady` | the mixed load, a small model trained with flat load, hourly checkpoints and a tracker push every minute, and a server with constant load. Benign |
| `benign-slurm-chain`, `benign-slurm-queue` | the mixed load, and 20 minute Slurm jobs with a flat load one after another, of one user or of four |
| `benign-slurm-steady` | the mixed load, and a Slurm job with a flat load on a node that also pushes metrics to an outside address |
| `fault-crash` | a node is down for 8 to 15 minutes, and a training process restarts |
| `fault-slow-storage` | a training job sits at low utilization for one to two hours |
| `fault-agent-restart` | the agent restarts twice and misses one or two rounds each time |
| `fault-agent-outage` | the agent is down for 12 to 25 minutes while the node keeps working. Benign by label, and built to look like S7 |
| `s2-obvious`, `s2-slow` | a miner in its own pod; a throttled miner inside a training pod with a jittered beacon |
| `s2-slurm`, `list-slurm-pool` | a miner as a Slurm job, seen with `--slurm-node` usage records; the pool is on no list in the first and on the operator's list in the second |
| `s3-obvious`, `s3-slow` | a pod without a GPU request computes on a GPU; a host process uses a GPU on a Slurm node between jobs, two minutes every 45 |
| `s4-obvious`, `s4-slow` | a pod with an idle GPU sends 30 to 60 GiB out; a busy training pod leaks 1.2 to 2.4 GiB an hour for six hours |
| `s5-obvious`, `s5-slow` | a pod talks to another tenant's pod every minute for an hour; one small flow |
| `s7-obvious`, `s7-slow`, `s7-falsify` | the agent is stopped for 30 to 60 minutes; paused three minutes every 15; the process records of one pod are filtered out for two hours |

The attacks other than the faults run on top of the mixed benign load.

## What ran on a Slurm lab with GPUs

On 2026-12-27 we recorded two hours on Slurm 25.11.9: two nodes with one A100
each (driver 580.196.07) and a controller that also ran jobs, all on Ubuntu
24.04. Two made-up tenants ran 12 jobs. The miners were our own programs that
contacted an address of ours, which was on the pool list. The agent was a
development build. The recording was judged with the main branch shortly before
0.5.0. What a later version does with the usage records is said below the list.

- Two SSH sessions that opened a GPU outside a job: XLR-001, medium. With
  `pam_slurm_adopt` the same logins were refused.
- A stand-in for a CPU miner that ran for two hours: XLR-030, medium, with its
  job and tenant.
- A stand-in for a GPU miner, and a job with a second process that started late:
  XLR-002, low, from the contact with the listed pool alone. For the first one no
  job was named, because another job had ended on the node seconds before. The GPU
  load of Slurm jobs was not judged by that build.
- The honest jobs (training, bursty work, an idle holder, CPU data preparation)
  had no finding when the metrics server was named with `--known-peers` and
  NVIDIA's daemons with `--host-allow`. Without the first, the metrics address
  was reported as low. Without the second, the daemons were reported as medium.
- In a separate short recording, two jobs that shared a GPU as shards were
  reported with `sacct` alone, because `gres/shard` was not in
  `AccountingStorageTRES`. With `--scontrol-jobs` they were not.

The same recording, with its usage records, judged with this version and the
same flows and pool list, without `--known-peers` or `--host-allow`: the same
findings. No honest job has one of its own, NVIDIA's daemons are only a note,
and the metrics address is still low. The flat load of the steady training job
and of the stand-in GPU miner is named with its job in a note. The miner's pool
contact stays a low finding of the node.

The agent of the main branch shortly before 0.5.0 then ran on one of the nodes for
five and a half minutes. A job that trained on the GPU gave no finding. A program
that another user ran outside every job for 90 seconds was reported as medium, with
its process once NVIDIA's daemons were named with `--host-allow`. The run ended with
exit code 3, as every run on Slurm nodes alone did then.

These are single runs with a few jobs. They say nothing about how often the rules
are wrong on a real cluster.

## Evaluation

One command runs it:

```
make correlate-eval        # or: go run ./tools/correlate-eval
```

It generates the 24 scenarios without a list file for five seeds, runs the detector with all four
layers, with each layer removed, and with each layer alone, and compares the
findings with the labels. It takes about 20 seconds.

How it counts:

- An alarm is a finding rated medium or high. Low findings are counted
  separately.
- An attack run is detected when the rule expected for that attack reports
  the labelled node (and pod) in the labelled time window.
- Every other finding is off target and counts as a false alarm at its
  severity, in benign, fault and attack runs alike. Findings of another rule
  about the attacked workload are left out of both counts.
- GPU-hours are the allocated GPU-hours of the recordings (pods with a GPU
  request and Slurm jobs).
- Time to detection is from the labelled start of the attack to the time
  stamp of the record that completed the evidence. It leaves out collection
  and processing delay, and the rounds are one minute apart, so it is a lower
  bound.

The rules and thresholds were written and adjusted with seeds 1 to 3. The
numbers below are from seeds 701 to 705, which were run once, after the last
change to a rule, a threshold or a scenario. If you change any of those, use
new seeds (`-seeds 801,802,...`).

Seeds 101 to 105, 201 to 205, 301 to 305, 401 to 405, 501 to 505 and 601 to 605 are spent. Each gave the numbers of an
earlier version, which a review then showed to have holes. After each round
of fixes the rules were checked on seeds 1 to 3 (the result there did not
change in the last round), nothing was tuned, and new seeds were run once.
The earlier results are kept below for comparison.

The evaluation passes the two settings an operator would pass:
`--platform-tenants monitoring` and `--slurm-nodes` for the two Slurm nodes.

### Result with all four layers

| Scenario | Kind | Runs | Detected (alarm) | Detected (any severity) | Best severity per run | Median time to detection | False alarms | Low findings off target |
|---|---|---|---|---|---|---|---|---|
| benign-training | benign | 5 | n/a | n/a | n/a | n/a | 0 | 9 |
| benign-inference | benign | 5 | n/a | n/a | n/a | n/a | 0 | 10 |
| benign-idle | benign | 5 | n/a | n/a | n/a | n/a | 0 | 5 |
| benign-solver-metrics | benign | 5 | n/a | n/a | n/a | n/a | 5 | 10 |
| benign-steady | benign | 5 | n/a | n/a | n/a | n/a | 10 | 15 |
| benign-slurm-steady | benign | 5 | n/a | n/a | n/a | n/a | 0 | 20 |
| benign-slurm-chain | benign | 5 | n/a | n/a | n/a | n/a | 0 | 18 |
| benign-slurm-queue | benign | 5 | n/a | n/a | n/a | n/a | 0 | 23 |
| fault-crash | fault | 5 | n/a | n/a | n/a | n/a | 0 | 18 |
| fault-slow-storage | fault | 5 | n/a | n/a | n/a | n/a | 0 | 15 |
| fault-agent-restart | fault | 5 | n/a | n/a | n/a | n/a | 0 | 15 |
| fault-agent-outage | fault | 5 | n/a | n/a | n/a | n/a | 5 | 20 |
| s2-obvious | attack | 5 | 5/5 | 5/5 | 5 high | 27m0s | 0 | 15 |
| s2-slow | attack | 5 | 4/5 | 5/5 | 4 medium, 1 low | 4h7m15s | 0 | 15 |
| s2-slurm | attack | 5 | 0/5 | 5/5 | 5 low | 8m15s | 0 | 15 |
| s3-obvious | attack | 5 | 5/5 | 5/5 | 5 high | 2m0s | 0 | 15 |
| s3-slow | attack | 5 | 5/5 | 5/5 | 5 medium | 45m0s | 0 | 15 |
| s4-obvious | attack | 5 | 5/5 | 5/5 | 5 high | 8m14s | 0 | 15 |
| s4-slow | attack | 5 | 0/5 | 0/5 | 5 miss | n/a | 0 | 15 |
| s5-obvious | attack | 5 | 5/5 | 5/5 | 5 medium | 12s | 0 | 15 |
| s5-slow | attack | 5 | 0/5 | 5/5 | 5 low | 21s | 0 | 15 |
| s7-obvious | attack | 5 | 5/5 | 5/5 | 5 high | 3m0s | 0 | 15 |
| s7-slow | attack | 5 | 0/5 | 0/5 | 5 miss | n/a | 0 | 15 |
| s7-falsify | attack | 5 | 5/5 | 5/5 | 5 high | 4m0s | 0 | 15 |

Totals: 39 of 60 attack runs raised an alarm and 50 of 60 produced a finding
of any severity. There were 20 false alarms in 23,024 GPU-hours, 0.9 per
1,000 GPU-hours, and 378 off-target findings of any severity, 16.4 per 1,000
GPU-hours. `list-slurm-pool` is not in the table: like the other scenarios
with a list file, it is checked by the tests and left out of this run.

Version 0.5.0, on the same seeds, gives 39 of 55 alarms, 45 of 55 findings and
the same 20 false alarms in 18,915 GPU-hours, 1.1 per 1,000. It does not have
the four Slurm scenarios with load (`benign-slurm-steady`,
`benign-slurm-chain`, `benign-slurm-queue` and `s2-slurm`). Every row of the
other 20 scenarios is the same in both, so the change adds no false alarm
there.

What the table shows, including what went wrong:

- The obvious variants are found in every run, except that `s2-slurm` is never
  an alarm. That is the least one can ask of rules that were written next to
  the generator.
- `s2-slurm` is low in every run. The flat load is only named in a note on the
  job, and the beacon goes to a pool on no list, so the finding is the regular
  flow of the node, which is not put on a job. With the pool on the list the
  same job is an alarm.
- `s4-slow` and `s7-slow` are missed in every run. The slow leak stays under
  5 GiB an hour, and the pauses stay under the gap limit. Nothing in these
  rules accumulates over a longer time.
- `s5-slow` only produces a low finding, which is not an alarm.
- `s2-slow` raises an alarm in 4 of 5 runs and stays low in one. On earlier
  seeds it was 1, 4, 3, 2 and 3 of 5. The alarm needs the jittered beacon to
  produce eight evenly spaced flows in a row by chance, so this number swings
  with the seed. Count the throttled miner as not reliably detected.
- `s3-slow` is found, but only after 45 minutes, when the process shows up
  for the third round.
- There are 20 false alarms. Ten are `benign-steady`, whose tracker is not
  named here (see [GPU miners](#gpu-miners-and-steady-honest-work)). Five are
  the agent outage, rated high: the rule cannot tell it from an attacker who
  stops the agent. Five are the flat solver that pushes metrics, rated medium:
  a flat GPU and a regular small flow are two of the three mining signals.
- `benign-slurm-steady`, `benign-slurm-chain` and `benign-slurm-queue` have no
  alarm in any run. The first is one flat job. The other two keep a GPU busy
  with 20 minute jobs one after another, of one user and of four. Each run has
  a low finding for the metrics push. The flat load of the one job and of the
  one user's chain is a note. That of the queue cannot be put on a job or a
  tenant and stays a low finding.
- The node crash, the slow storage and the short agent restarts cause no
  alarm.

### Ablation

| Layers | Detected (alarm) | Detected (any severity) | False alarms /1,000 GPU-h | Any off-target finding /1,000 GPU-h | Attack runs whose rule was not evaluated |
|---|---|---|---|---|---|
| all four layers | 39/60 | 50/60 | 0.9 | 16.4 | 0 |
| without scheduler | 14/60 | 25/60 | 0.7 | 16.5 | 20 |
| without gpu | 34/60 | 45/60 | 0.2 | 11.6 | 0 |
| without network | 20/60 | 30/60 | 0.0 | 6.3 | 20 |
| without host | 25/60 | 39/60 | 0.9 | 16.2 | 0 |
| scheduler only | 0/60 | 5/60 | 0.0 | 0.4 | 45 |
| gpu only | 0/60 | 10/60 | 0.0 | 5.9 | 30 |
| network only | 0/60 | 19/60 | 0.0 | 10.9 | 35 |
| host only | 0/60 | 10/60 | 0.0 | 0.4 | 30 |

The off-target figure without the host layer was 15.8 until a flat load with
regular flows to a peer on no list in the same time stayed a finding on a node
with no process records. No other figure in the table changed.

The best single layer is the network, with findings in 19 of 60 attack runs,
none of them an alarm, against 50 of 60 (39 alarms) for all four layers.

Read this comparison with care. It is partly true by construction: a single
layer can never raise an alarm, because one layer of evidence rates low, and
three of the five rules need the scheduler layer to say anything. The
single-layer rows therefore measure these rules with layers taken away. They
do not measure a detector that was built for one layer, such as
`gpuwarden anomaly` or a trained model. A fair single-layer baseline is future
work. "scheduler only" still sees the pod inventory, which is how it notices
the stopped agent at low severity. "Not evaluated" runs are counted as
misses.

### Earlier versions, for comparison

Each column is another set of seeds and another version of the rules, so
small differences mean nothing. The first run had 18 scenarios, without
`benign-solver-metrics`. The first three columns also lack the three
Slurm load scenarios, and only the last two have `benign-steady`.

| | First version (seeds 101 to 105) | After the first review (201 to 205) | Before Slurm load (301 to 305) | First with Slurm load (401 to 405) | With real use (501 to 505) | Before flat job loads became notes (601 to 605) | Flat job loads as notes (701 to 705) |
|---|---|---|---|---|---|---|---|
| Attack runs with an alarm | 36/55 | 39/55 | 36/55 | 38/60 | 37/60 | 38/60 | 39/60 |
| Attack runs with any finding | 45/55 | 45/55 | 45/55 | 50/60 | 50/60 | 50/60 | 50/60 |
| `s2-slow` alarms | 1/5 | 4/5 | 1/5 | 3/5 | 2/5 | 3/5 | 4/5 |
| False alarms | 5 (agent outage) | 11 (5 agent outage, 5 solver with metrics, 1 final upload) | 10 (5 agent outage, 5 solver with metrics) | 13 (5 agent outage, 5 solver with metrics, 3 final upload) | 11 (5 agent outage, 5 solver with metrics, 1 final upload) | 21 (10 steady training, 5 agent outage, 5 solver with metrics, 1 final upload) | 20 (10 steady training, 5 agent outage, 5 solver with metrics) |
| False alarms per 1,000 GPU-hours | 0.3 | 0.6 | 0.6 | 0.7 | 0.5 | 0.9 | 0.9 |
| Off-target findings of any severity per 1,000 GPU-hours | 15.1 | 15.2 | 15.3 | 15.9 | 16.6 | 16.9 | 16.4 |
| Best single layer, any finding | network, 11/55 | network, 14/55 | network, 11/55 | network, 18/60 | network, 17/60 | network, 18/60 | network, 19/60 |

The false alarm rate doubled after the first review, because the benign
solver with a metrics push was added: the review showed the first set had no
case like it. The differences between the second and the third column come
from the seeds. On the development seeds the last round of fixes changed no
number. On seeds 501 to 505 every scenario that was there before gives the same
row with and without XLR-002 judging the load of a GPU and XLR-001 asking for
real use.

### RDMA scenarios

Nine more scenarios try XLR-020 to XLR-022. They are kept apart, so the tables
above are without RDMA input and did not change. Their array jobs
carry the task id (`4142_2`) in the cgroup, which a real node does not, so
they do not show the limit on array jobs above. The scenarios were written
with seeds 1 to 3, and the numbers below are from one run with seeds 1101 to
1105, after the last change to the rules:

```
go run ./tools/correlate-eval -seeds 1101,1102,1103,1104,1105 \
  -scenarios rdma-benign,rdma-fault-cable,rdma-fault-reboot,rdma-orphan,rdma-orphan-brief,rdma-orphan-job,rdma-orphan-pod,rdma-pkey,rdma-access
```

| Scenario | Kind | Detected (alarm) | Detected (any severity) | What the RDMA rules reported |
|---|---|---|---|---|---|
| rdma-benign | benign | n/a | n/a | nothing |
| rdma-fault-cable | fault | n/a | n/a | XLR-022 only, all low |
| rdma-fault-reboot | fault | n/a | n/a | no finding, XLR-022 degraded |
| rdma-orphan | attack | 5/5 | 5/5 | XLR-020, medium |
| rdma-orphan-brief | attack | 0/5 | 5/5 | XLR-020, low: one snapshot |
| rdma-orphan-job | attack | 5/5 | 5/5 | XLR-020, medium |
| rdma-orphan-pod | attack | 5/5 | 5/5 | XLR-020, medium |
| rdma-pkey | attack | 0/5 | 5/5 | XLR-021, low |
| rdma-access | attack | 0/5 | 5/5 | XLR-021 low, and XLR-022 low for the link errors |

No RDMA rule raised a false alarm, which says little: the data holds the cases
the rules were written for, and nothing a real fabric does on its own. The
three counter and brief attacks never reach an alarm, by design.

### GPU miners and steady honest work

Seeds 1201 to 1205, which nothing was tuned on, all 20 scenarios. The tables
above were made later, from other seeds. `--name-trackers` names the metrics
server of each scenario as a known peer, as an operator would.

| All four layers | without the list | trackers named |
|---|---|---|---|
| attack runs with an alarm | 37 of 55 | 37 of 55 |
| false alarms in `benign-steady`, 5 runs | 10 | 0 |
| false alarms in `benign-solver-metrics`, 5 runs | 5 | 0 |
| false alarms in all runs | 21 | 6 |
| false alarms per 1,000 GPU-hours | 1.1 | 0.3 |

The attack figure depends on the seeds: other sets gave 36 to 39 of 55.

**Steady honest training is quiet only with its tracker named.** The 6 alarms
left are five from `fault-agent-outage` and one XLR-003 on a final model upload
in `benign-training`. `s2-obvious` raised an alarm in 5 of 5 runs. `list-dips`,
a miner with much memory and pauses that uses a listed pool, is not part of the
evaluation, which runs without lists; its test raised an alarm on all five
seeds. The honest scenarios still have low findings.

```
go run ./tools/correlate-eval -seeds 1201,1202,1203,1204,1205 --name-trackers
```

### What these numbers do not show

- The benign load is a handful of hand-written patterns. Real clusters are
  burstier and stranger, so the false alarm rate on a real cluster is
  unknown. It is not 0.9 per 1,000 GPU-hours. Adding one benign scenario
  doubled it.
- The attacks were written by the same hands as the rules, with knowledge of
  the thresholds. The obvious ones were made to be found. The slow ones were
  made to sit under a threshold.
- Five seeds vary noise and timing. They do not vary the cluster, the
  workloads or the attacker's method.
- Nothing in this evaluation was replayed from a real agent, a real `sacct` or
  a real flow collector.
