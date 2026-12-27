# Four abuse cases on a Kubernetes cluster without GPUs

A throwaway lab that acts out four things a tenant or a thief could do, records
them with real tools and runs `gpuwarden correlate` on the records. Each case
has an honest counterpart. All traffic stays on one machine: the "outside" is a
container on an internal Docker network with an address from a documentation
range. There is no miner, no pool and no real account.

## The cluster

kind 0.33.0 with node image `kindest/node:v1.34.0`, one control plane and two
workers, API audit logging on ([audit-policy.yaml](audit-policy.yaml)).
NetObserv 2.0.3 (Helm chart, every packet counted, Kafka 4.2.0 export),
cert-manager and trust-manager for it, and `gpuwarden agent` on both workers.
The nodes carry the label `nvidia.com/gpu.present=true` only so that the
agent's DaemonSet runs there.

Two client machines hold the same certificate of the test user `user-a`:
`laptop` (192.0.2.0/24), the usual one, and `elsewhere` (203.0.113.0/24), the
thief's.

## Run it

Needs kind, kubectl, helm, docker and jq, at least 60 GB of free disk, and the
image built from this repository. Each node is capped at 8 CPUs and 8 GB.

```
docker build -t gpuwarden:lab ../..
./up.sh
./run.sh clean && ./keep.sh clean
./run.sh cases && ./keep.sh cases
./down.sh
./history.sh    # only after new recordings
```

The scripts use their own kubeconfig in `./work` (or `$WORK`) and name it on
every call. `run.sh` leaves all records and reports there. `keep.sh` copies the
ones kept in [recordings/](recordings/), without the boot id, the node
addresses and everything outside the two tenants. A test replays them
(`TestLabK8sRecordings`).

On the machine this ran on, Docker often could not stop the nodes at the first
try. `down.sh` waits and tries again; check `docker ps` afterwards.

## Result

Run of 2026-12-27, twice with the same network and agent findings.
`correlate` ran without GPU and process records, so what needs them was not
evaluated. The stolen account is judged by XLR-007, which reads who created
which Job from the audit log and needs a history of that user.

The records come from the agent and converters of commit `00a8876`, which did
not record CPU use yet. A test judges them with the current rules and checks
the findings of the table.

| Case | What was done | What fired | Honest counterpart | What fired on it |
|---|---|---|---|---|
| Stolen account | `user-a` creates a Job for 8 GPUs from `elsewhere` (the Job stays Pending) | With the history: XLR-007, low. Without it: not judged, and the rule says so | `user-a` creates four Jobs for 1 to 4 GPUs from `laptop` | nothing |
| Data theft | 6 GiB from a pod of `tenant-a` to the outside | XLR-003, low | 6 GiB between two pods of `tenant-a`, and 512 MiB to the outside | nothing |
| Tenant contact | a pod of `tenant-a` downloads 200 KiB three times from a pod of `tenant-b` | XLR-004, medium | the same between two pods of `tenant-a`, and DNS lookups | nothing |
| Silenced monitoring | the agent is taken off one worker for 6 minutes, its pods keep talking | XLR-005, high, and XLR-040, low | the agent pod is deleted and comes back | nothing, XLR-040 notes the restart |

All four cases were flagged, two of them only as low: the data theft and the
stolen account. A low finding is one to read when there is time, not an alarm.

False alarms in the clean period (about 8 minutes): **0**. That is a short
period on a quiet cluster. It says little about a real one.

### The history for the stolen account

XLR-007 calls a source known after logins on 3 days over 14 days, and a Job
unusual against earlier ones. A lab run of minutes has neither. So
[history/](history/) holds a past for `user-a`: **recorded in the lab, dates
moved**. `./history.sh` copies the four honest Jobs of the clean period to each
of the 15 days before and gives the copies new names and uids. It is not a real
history, and it says nothing about how the rule does on one.

With it, the thief's Job is flagged because it comes from a new source and asks
for at least twice the largest earlier Job (8 GPUs against 4). Only the size
made it unusual. The copies have the hour of the real Jobs, so the thief's hour
looked ordinary. A thief who asks for no more than the owner does, at the
owner's usual hours, would not be flagged by these records.

```
gpuwarden events --from kube --in history/objects.json --audit history/audit.jsonl --out history.jsonl
gpuwarden events --from kube --in recordings/cases/objects.json --audit recordings/cases/audit.jsonl --out cases.jsonl
gpuwarden correlate --telemetry recordings/cases/agent.jsonl --flows recordings/cases/flows.jsonl \
  --events cases.jsonl --events history.jsonl \
  --platform-tenants kube-system,netobserv,netobserv-privileged,gpuwarden-system,cert-manager,local-path-storage
```

### What the runs could not judge

Every run ended with exit 3, also the clean one:

- there is no GPU, so XLR-001 was not evaluated and the other rules ran without
  the gpu and host layers;
- the NetObserv conversion was partial: some records had no pod or node at
  either end, and in one stretch the records of two nodes did not agree;
- about 1,500 cluster flows in the clean run and 2,000 in the other had an end
  with no pod record: service and gateway addresses, and pods on the control
  plane, where no agent runs. XLR-004 says so and does not judge them.

That last point matters. An earlier version of this lab restarted both agents
by accident and lost the log of one of them. The tenant contact then went
unreported, and the only sign was that count in the rule's status.

Not tried: any GPU, a network plugin other than kind's, traffic through a
Service or a load balancer, sampled flows, and anything slower or quieter than
the four cases above.
