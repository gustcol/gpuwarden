# Flow record schema (version 1)

`gpuwarden correlate --flows <file>` reads network flows as JSON lines: one
JSON object per line, UTF-8. The machine-readable schema is
[flows.schema.json](flows.schema.json).

GPUWarden has no collector that writes this format. It is a small format of
our own, defined so that the cross-layer rules have a network layer to read.
`gpuwarden flows` converts exports of the Network Observability operator into
it, see [NetObserv input](#netobserv-input), and Hubble exports into contacts,
see [Hubble input](#hubble-input). For any other source (conntrack
accounting, switch flow export) you have to convert it yourself. The NetObserv
conversion has run on exports of a lab cluster
([what ran](#what-has-run)).

A record says that a source exchanged bytes with a peer during an interval.
The source is a pod (`node`, `namespace`, `pod`) or, without a pod, the node
itself, which is how traffic of Slurm jobs and of the host network is
written. One record per source, peer and interval is enough; both directions
of a conversation may be written, the rules merge them.

| Field | Type | Notes |
|---|---|---|
| `schemaVersion` | string | `"1"`, required |
| `type` | string | `"flow"` or `"contact"`, required. A contact is from a source that counts no bytes. It has no `bytesOut` and `bytesIn`, which is not the same as 0 |
| `time` | string | start of the interval, RFC 3339, required |
| `durationSeconds` | number | length of the interval, 0 to 86400. Left out means 0: the record is an instant at `time`. Which job or tenant had the node is then judged at that instant only, so a writer that sums an interval must give its length, or traffic that ran into the next job can be put on the one before. XLR-003 spreads a record longer than an hour evenly over its duration, adds it to every window it overlaps, and counts it as not judged when it holds more than the limit in total. XLR-005 only counts a record that lies inside a silence as proof that the node was up |
| `node` | string | node of the source, required. Spell it as the agent and `sacct` do |
| `namespace`, `pod` | string | the source pod. Both or neither |
| `peer` | string | address or name of the other end. Needed for the beacon check of XLR-002 |
| `peerName` | string | optional, the DNS name of the peer when the source knows it. It is matched against the pool list of `--lists`. A name that is on no list is counted and not kept, in `peerName` and in `peer` alike. `gpuwarden flows` does not fill it |
| `peerPort` | integer | 0 to 65535 |
| `peerScope` | string | `cluster` or `external`, required. The collector decides, for example from the pod and node address ranges |
| `peerNode` | string | for a cluster peer, its node |
| `peerNamespace`, `peerPod` | string | for a cluster peer that is a pod. Both or neither |
| `protocol` | string | for example `tcp` |
| `bytesOut` | integer | bytes from the source to the peer, 0 to 2^50. Leave it out when the source does not count bytes: it then means unknown, not 0. A `contact` must leave it out |
| `bytesIn` | integer | bytes from the peer to the source, the same |
| `sampling` | integer | optional. `1`: every packet was counted. Above 1: one packet or record in that many, so the counters are lower bounds and whole flows may be missing. `0`: the writer does not know. Left out: nothing is stated, and the record is taken as it is. Up to 2^30 |
| `partial` | boolean | optional. A converter sets it when it could not use some of its input |

What the rules use:

- XLR-002 looks at external flows of at most 1 MiB to one `peer` and
  `peerPort`, and at the gaps between their `time` values. An aggregate that
  rounds `time` to the interval hides a beacon.
- XLR-003 sums `bytesOut` of external flows per source.
- XLR-004 resolves both ends of a cluster flow to jobs or pods. A cluster
  flow whose peer carries neither `peerNode` nor `peerPod` cannot be resolved
  and is counted as not judged.
- Contacts give XLR-004 and XLR-005 what they need. XLR-004 is degraded when
  it finds contacts between tenants, because a small one cannot be told from a
  large one. XLR-003 is not evaluated
  when every record is a contact, and degraded when some to outside peers are.
  XLR-002 does not
  check a contact for small regular flows and is reported as degraded. A
  gpuwarden build from before `contact` refuses the file.
- XLR-005 takes a flow whose `node` or `peerNode` is a silent node, and whose
  interval lies inside the silence, as a sign that the node was up. Hourly
  totals cannot show that for a silence of 45 minutes.
- The rules compare the nodes and the time the flow records cover with the
  telemetry. Where they do not match, the rules that read both are degraded.

A rule that reads the network layer is reported as degraded when a record
says it is sampled, does not know, or is partial. Findings are still reported.
A gpuwarden build from before these two fields ignores them.

A reader must reject a `schemaVersion` it does not know. `gpuwarden correlate`
ignores unknown fields, and rejects the whole file on a line that is not
valid JSON, lacks a required field, or has a value out of range. The error
names the line and does not quote it.

## Example

```json
{"schemaVersion":"1","type":"flow","time":"2026-03-02T06:00:12Z","durationSeconds":60,"node":"gpu-node-0","namespace":"tenant-d","pod":"infer-d-0","peer":"198.51.100.20","peerPort":443,"peerScope":"external","protocol":"tcp","bytesOut":25310,"bytesIn":600}
{"schemaVersion":"1","type":"flow","time":"2026-03-02T06:00:31Z","durationSeconds":60,"node":"gpu-node-1","namespace":"tenant-b","pod":"train-b-0","peer":"10.42.1.5","peerPort":29500,"peerScope":"cluster","peerNode":"gpu-node-2","peerNamespace":"tenant-b","peerPod":"train-b-1","protocol":"tcp","bytesOut":412090368,"bytesIn":370881331}
{"schemaVersion":"1","type":"flow","time":"2026-03-02T06:11:07Z","durationSeconds":60,"node":"slurm-node-0","peer":"10.50.0.11","peerPort":29500,"peerScope":"cluster","peerNode":"slurm-node-1","protocol":"tcp","bytesOut":650117120,"bytesIn":650117120}
```

## NetObserv input

```
gpuwarden flows --from netobserv --in export.jsonl --out flows.jsonl \
  --cluster-cidr 10.128.0.0/14,172.30.0.0/16,192.168.10.0/24 \
  --external-cidr 0.0.0.0/0,::/0
gpuwarden correlate --telemetry agent.jsonl --flows flows.jsonl \
  --platform-namespaces gpu-operator
```

The command is offline and read only. It was written from the sources below
(read on 2026-12-23), and has run on exports of NetObserv 2.0.3 in a lab
([what ran](#what-has-run)).

### Getting an export

Two ways give JSON the converter reads. Both need `sampling: 1` for byte
counts you can trust, set before the period you want to look at:

```yaml
spec:
  agent:
    ebpf:
      sampling: 1        # the default is 50
  processor:
    logTypes: Flows      # the default
```

**Kafka exporter.** Works with or without Loki (`spec.loki.enable: false`,
though the lab had both on). Add to the FlowCollector:

```yaml
spec:
  exporters:
  - type: Kafka
    kafka:
      address: kafka.example.svc:9092
      topic: netobserv-flows-export
```

Create the topic first. In the lab the pipeline logged `Unknown Topic Or
Partition` and dropped every record until the topic existed, although the
broker creates topics on request. Read it to a file with the broker's console
consumer, up to the last offset. On a running cluster the topic never goes
quiet, so `--timeout-ms` alone does not end the read:

```
kafka-get-offsets.sh --bootstrap-server kafka.example.svc:9092 --topic netobserv-flows-export
kafka-console-consumer.sh --bootstrap-server kafka.example.svc:9092 \
  --topic netobserv-flows-export --partition 0 --offset earliest --max-messages <last offset> > export.jsonl
```

With more than one partition, read each, and pass every file with its own
`--in`. The consumer only returns what the topic's retention still holds.

**Loki.** If NetObserv already writes to Loki:

```
logcli --addr=<loki> --org-id=netobserv query '{app="netobserv-flowcollector"}' \
  --since=1h --limit=2000000 --batch=5000 --output=jsonl --include-common-labels --quiet > export.jsonl
```

### Converting and correlating

```
gpuwarden flows --from netobserv --in export.jsonl --out flows.jsonl \
  --cluster-cidr <pod range>,<service range>,<every range a node has an address in> \
  --external-cidr 0.0.0.0/0,::/0 --node-traffic ignore
gpuwarden correlate --telemetry node-a.jsonl --telemetry node-b.jsonl --flows flows.jsonl \
  --platform-tenants kube-system,netobserv --platform-namespaces gpu-operator
```

- The telemetry files are the output of `gpuwarden agent`, which records the
  pods. XLR-004 needs them.
- `--platform-tenants`: a DNS lookup is traffic with another namespace.
  Without the option XLR-004 reports every tenant pod that talks to CoreDNS in
  `kube-system`. Name the namespaces your platform runs in, and only ones that
  tenants cannot create pods in.
- `--cluster-cidr`: NetObserv names a node by one address. Other addresses of
  the node have no Kubernetes object, and count as outside unless a range
  holds them. In the lab a second network of the nodes, left out of the
  option, gave a false XLR-002 finding.

### What has run

A lab of two virtual machines (Ubuntu 24.04, kernel 6.8, QEMU without
hardware virtualization), k3s 1.37.4 with flannel, NetObserv 2.0.3 community
from its Helm chart, eBPF agent sampling 1, one flowlogs-pipeline replica,
with both a Kafka 4.2.0 export and Loki read with logcli 3.6.24. Test pods in
two namespaces requested a made-up `nvidia.com/gpu` resource. The outside was
a network namespace on one node with addresses of 198.51.100.0/24. No GPU was
involved.

| Sent by the test pods | Converted (`bytesOut`) | `correlate` |
|---|---|---|
| 6 GiB (6442450944 bytes) from one pod to the outside | 6455340829 (Loki), 6455292559 (Kafka), in two separate runs | XLR-003 |
| three downloads of 200 KiB between two namespaces, across nodes | 623451, 621669 | XLR-004, one finding |
| 512 MiB to the outside, below the limit | 537946798 | nothing |
| traffic inside one namespace, DNS, small downloads | | nothing, with `--platform-tenants` |

- Both exports loaded as they were. Every copy that the two nodes and the
  several interfaces of one node saw was merged.
- After source NAT the upload appears again under the node address.
  `--node-traffic include` reports it a second time, under the node. The
  default and `ignore` do not.
- The runs still ended with exit 3. A few records had no pod or node at either
  end (traffic of the nodes' second network), and in a few stretches the two
  nodes' records could not be reconciled.
- With the agent's default sampling of 50 the same 6 GiB arrived as 132 MB.
  XLR-003 did not report it, and the run said that its input was sampled.
- With the agent features `DNSTracking`, `FlowRTT` and `PacketTranslation` on
  (Kafka), the records loaded too.

Not tried: OpenShift and OVN-Kubernetes, LokiStack, the Kafka deployment
model, TLS to Kafka, conversation tracking, IPv6, load balancers, host network
workloads, and a cluster of real size.

### What it reads

JSON lines with the field names of the
[flows format reference](https://github.com/netobserv/network-observability-operator/blob/main/docs/flows-format.adoc):

- messages of the Kafka exporter, one JSON object each
  ([encode_kafka.go](https://github.com/netobserv/flowlogs-pipeline/blob/main/pkg/pipeline/encode/encode_kafka.go));
- lines of `logcli query --output=jsonl --include-common-labels`
  ([jsonl.go](https://github.com/grafana/loki/blob/main/pkg/logcli/output/jsonl.go)).
  Without that flag logcli drops every label that all streams of the result
  share
  ([print.go](https://github.com/grafana/loki/blob/main/pkg/logcli/print/print.go)),
  and the operator moves `SrcK8S_Namespace`, `SrcK8S_Type` and
  others out of the line into Loki labels
  ([write_loki.go](https://github.com/netobserv/flowlogs-pipeline/blob/main/pkg/pipeline/write/write_loki.go)).
  A record with `_HashId` or `numFlowLogs` but no `_RecordType` is not judged.
  A default export has none of the three.
  logcli returns 30 entries by default
  ([documentation](https://github.com/grafana/loki/blob/main/docs/sources/query/logcli/getting-started.md)),
  so set `--limit` high enough for the whole period. The converter cannot tell
  that an export was cut short.

The OpenTelemetry exporter is not supported. It renames the fields and keeps
neither `Sampling` nor `_RecordType`
([field mapping](https://github.com/netobserv/network-observability-operator/blob/main/internal/pkg/helper/otel/otel-config.json)),
so sampled data and conversation records could not be told apart from the
rest. The IPFIX exporter is not supported either, and nothing here was checked
against the IPFIX agent.

### How a record is converted

| Topic | Rule |
|---|---|
| Source | The pod end of the record. `Bytes` are `bytesOut` when the pod sent them and `bytesIn` when it received them. Between two pods each direction has its sender as the source. Otherwise the two directions of one port pair become one record when their times meet |
| Time | `TimeFlowStartMs` and `TimeFlowEndMs` are milliseconds since 1970 ([agent decoder](https://github.com/netobserv/netobserv-ebpf-agent/blob/main/pkg/decode/flows/decode_protobuf.go)) |
| `peerScope` | `cluster` when the peer is a pod, node or service. Otherwise the narrower of `--cluster-cidr` and `--external-cidr` that holds the address. No match, or the same width in both: not judged |
| Services | A service address is a cluster peer without a pod, so XLR-004 reports it as not resolved. See below for what is behind it |
| Copies | See below |
| Conversation records | `_RecordType` other than `flowLog` is ignored: those records add up the bytes of the flow logs. One is not judged when its connection has no flow log covering its start and end, or fewer flow logs than its `numFlowLogs` names, because bytes are then missing. A conversation that began before the export window is therefore not judged: export from before it started. Without `numFlowLogs` a gap in the middle is not noticed |
| ICMP | `IcmpType` and `IcmpCode` are part of what identifies a flow when copies are looked for, not when a request and its reply are joined |
| Nothing counted | A record with neither `Bytes` nor `Packets`, such as one that only holds packet drops, is ignored |
| Names | DNS names, MAC addresses, labels and everything else the format has no field for are dropped |

**The same packets appear more than once.** A message delivered twice is
dropped, also when only `TimeReceived` differs. One agent keeps one entry per connection (addresses, ports, protocol,
ICMP type and code,
[types.h](https://github.com/netobserv/netobserv-ebpf-agent/blob/main/bpf/common/types.h))
and empties it each time it reports
([tracer_map.go](https://github.com/netobserv/netobserv-ebpf-agent/blob/main/pkg/flow/tracer_map.go)),
so all records with the same `AgentIP` are different packets and are added up,
also when their times overlap by a little. The sending and the receiving node
both report a connection, though. Within a stretch of overlapping or close
records (`--skew`, 30s) the converter keeps the records of the node with the
most bytes. Records of another node that are further than `--skew` from all of
them are added, because nobody else can have seen those packets. The rest have
to be found among the kept records within a second of them. When they are not,
or when something had to be added, the whole output is marked `partial`: the
nodes lost packets, took over from each other or have clocks apart, and the
records cannot say which. Two nodes rarely count the same bytes exactly, so up
to one percent of a record is let go, and the node with more bytes is the one
kept. Copies are only counted twice if two nodes' clocks
differ by more than `--skew`. Without `AgentIP`, `FlowDirection` and the
interfaces stand in for it, and overlapping records that look alike are treated
as copies and marked `partial`.

**Services, load balancers and node addresses.** A record of traffic to such
an address holds the address the sender used, not where the packets went, and
it can lead outside the cluster. NetObserv names no Service for a load balancer
or a node address. With the agent feature `PacketTranslation` (not on by
default) the record also has `XlatDstAddr`, `XlatDstPort` and
`XlatDstK8S_Type`, the other end of the node's address translation
([pkt_translation.h](https://github.com/netobserv/netobserv-ebpf-agent/blob/main/bpf/flows/pkt_translation.h)).
This is used for every destination in the cluster that is not a pod, and a
backend outside the cluster is written as the peer.

Without the fields the backend of a Service or of a cluster address with no
object is unknown, which is true of almost every such record in a default
export. Marking all of them would make every run incomplete, so the converter
adds up what each pod, and each node with `--node-traffic include`, sent that
way over the whole input and marks the output `partial` when one reaches
`--service-limit-gib` (1 GiB). Downloads do not count. A node address has a
node object and is not added up.

Jobs that upload checkpoints or datasets through a Service, or to a storage
server inside `--cluster-cidr` that is not a pod or node, will reach the limit:
turn on `PacketTranslation` (this settles Services, not a real host), or raise
the limit if you accept the gap. **The gap:** below the limit, an upload that
leads outside is written as cluster traffic and nothing says so beyond the note
in the summary.

**Hosts you know.** `--known-backend 192.168.10.50/32` (repeatable) names hosts
in the cluster ranges with no Kubernetes object, such as storage servers, that
you know the data stays on. Uploads to them have no limit and get their own
line in the summary, with the ranges. It does not apply to anything with a
Kubernetes object, to a destination a translation names or contradicts itself
about, or to link-local addresses, and `/0` is refused. You are vouching for
the host: the converter cannot check that it does not forward the data.
`correlate` does not know the flag. There XLR-004 counts the address as an end
it could not resolve, and the run exits 3, unless the same address is in its
`--known-peers` (single addresses, not ranges).

**Node ports.** A node address has a node object, so traffic to it counts as
cluster traffic. A service on a port of a node can still lead outside. When a
pod or node sends `--service-limit-gib` or more to node addresses without a
translation to an outside backend, the summary says so. The result stays
complete.

**DNS cache.** A DNS cache on the node, such as NodeLocal DNSCache, is written
as a cluster peer: an IPv4 link-local address on port 53, never the metadata
service 169.254.169.254. Data can leave in DNS names, so one pod or node may
send 256 MiB to it over the whole input before the output is marked `partial`
(or `--service-limit-gib`, if lower). A query is around 100 bytes, which makes
that over two million queries. A slow leak under the limit is not noticed.
Other link-local, multicast and loopback peers are not judged.

**Node addresses.** NetObserv names host network pods after their node
([informers.go](https://github.com/netobserv/flowlogs-pipeline/blob/main/pkg/pipeline/transform/kubernetes/informers/informers.go)).
The outside interface of a node can also show pod traffic a second time, under
the node address after source NAT. The two cannot be told apart, and counting
the copy would add the pods' uploads to the node. So traffic between a node and
anything that is not a pod is left out by default and counted as not judged.
`--node-traffic ignore` declares it out of scope. That also removes records
`correlate` uses to see that a node whose agent went silent was still on the
network, so XLR-005 can miss such a silence. `--node-traffic include`
writes it as node traffic.

### Sampling

The eBPF agent samples packets: with sampling 50, the operator's default, it
looks at one packet in 50 and does not scale the byte counts
([flows.c](https://github.com/netobserv/netobserv-ebpf-agent/blob/main/bpf/flows/flows.c),
[FlowCollector reference](https://github.com/netobserv/network-observability-operator/blob/main/docs/FlowCollector.md)).
The converter copies the counters as they are and writes `sampling` on every
record, so `correlate` reports its network rules as degraded. For sampled
records XLR-002 divides its size limit for a small flow by the interval. A
record without
a `Sampling` field is written as `0` (not known), unless you give `--sampling`.
For complete data set `spec.agent.ebpf.sampling: 1`, which costs more on
every node.

Some losses leave no trace in the records and cannot be reported: eBPF flow
filters, query filters without a sampling value, the processor deduper
(`spec.processor.deduper`, its `Sample` mode does not mark what it keeps,
[flp_pipeline_builder.go](https://github.com/netobserv/network-observability-operator/blob/main/internal/controller/flp/flp_pipeline_builder.go)),
full agent maps, lost Kafka messages and an export that covers less time or
fewer namespaces than you think.

### Summary and exit codes

The summary on stderr gives the records read, written and merged, and the
skipped ones by reason. It warns about an input of exactly 30 lines, what
`logcli` returns unless `--limit` says otherwise. `--out` must be `-`, a new
file or a regular file, which is replaced. The file is readable by its owner
only (0600). Links, pipes and devices are refused.

Exit 0: everything was converted or held nothing to judge, and nothing is
sampled. Exit 2: usage error, or a file could not be read or written, or the
input mixes clusters. Exit 3: some records could not be judged or reconciled, a
source reached the limit for unknown backends, records are sampled or unknown
(`--allow-skipped` accepts that), or nothing was written. Run `correlate` even
after exit 3 if you like: the records carry `sampling` and `partial`, so its
report stays degraded.

**A default installation gives exit 3**, for two reasons. The agent samples one
packet in 50, and any record between two nodes, or between a node and anything
else that is not a pod, is left out as not judged. For a complete conversion:

- set `spec.agent.ebpf.sampling: 1` in the FlowCollector before the period you
  want to look at;
- run `gpuwarden flows` with `--node-traffic ignore` (node traffic is out of
  scope) or `include`;
- keep `spec.processor.logTypes: Flows`, export every namespace, and with
  `logcli` use `--include-common-labels` and a `--limit` above the number of
  records.

Other reasons listed in the summary, such as multicast peers, still give exit 3.
`--allow-skipped` accepts an incomplete result; it does not make it complete.

### Limits

- Run only on a small lab cluster ([what ran](#what-has-run)).
- Addresses are attributed by NetObserv at the time it saw them. A reused pod
  IP can be attributed to the wrong pod.
- A load balancer or ingress address has no Kubernetes object in the record. If
  it is not in `--cluster-cidr`, traffic to it from inside counts as external.
- A connection to a Service is only resolved through `XlatDstAddr`,
  `XlatDstPort` and `XlatDstK8S_Type`. Other `Xlat` fields are not read.
- A long connection is cut into one record per agent timeout. Small, regular
  pieces can look like the beacon XLR-002 searches for. Use `--known-peers`.
- At most 1 GiB per input file and 2,000,000 records per run
  (`--max-records`). Over the limit the run stops; it never truncates. Two
  million records need about 2 GiB of memory (1.7 GiB measured on synthetic
  records).
- One cluster per run.

## Hubble input

```
gpuwarden flows --from hubble --in node-a.log --in node-b.log --out contacts.jsonl
gpuwarden correlate --telemetry agent.jsonl --flows contacts.jsonl --platform-tenants kube-system
```

Hubble says who talked to whom. It counts no bytes, so this finds contact
between tenants (XLR-004) and not data theft (XLR-003 is not evaluated). The
command is offline and read only.

### Getting an export

Either of these gives JSON lines the converter reads:

- the [Hubble exporter](https://docs.cilium.io/en/stable/observability/hubble/configuration/export/)
  of Cilium (Helm `hubble.export.static.enabled=true`). Take the file, and its
  rotated copies, from the `cilium-agent` container of every node;
- `hubble observe -o jsonpb` against Hubble Relay. It returns only what the
  nodes still hold in their ring buffers, which is often a few minutes.

An export of one node only is enough for traffic of its own pods. A peer pod on
another node then has no node and is counted as not judged. Export filters and
field masks of the exporter are not visible in the file: what they leave out is
missing without a word.

### How a flow is converted

| Topic | Rule |
|---|---|
| Source | The pod end. Between two pods, the one that opened the connection (`is_reply`, else the higher port). Without a pod, the node |
| Node | Learned from the flows seen on a pod's own node. A node peer's address is known from the flows that node saw. Not known: not judged |
| Records | One per source, peer, pair of ports, protocol and minute, from the first to the last packet seen |
| `peerScope` | `cluster` for a pod, node or ingress, `external` for Cilium's `world`. `--external-cidr` makes other peers that are not pods or nodes external. A peer in `--cluster-cidr` that Cilium names no pod or node for is not judged |
| Verdicts | `DROPPED` and `ERROR` flows delivered nothing and are ignored. They do not remove the contact another node recorded. An attempt that a policy blocked therefore gives no finding, also one to a listed pool. The summary of the conversion counts the flows left out |
| Node to node | One record when both nodes saw it |
| Left out | Cilium health checks, multicast, socket events, agent and debug events |
| Not read | The layer 7 part: paths, headers and DNS names. Labels only for Cilium's own `reserved:` and `cidr:` ones |
| Host network pods | Cilium sees them as the node, so their traffic is node traffic |
| `--node-traffic` | `include` (default), `ignore` or `report`, for traffic without a pod at either end |

**A contact may be an attempt.** The node that sends records `FORWARDED`
before the other end decides. Traffic that an ingress policy on another node
then drops is still a contact, and XLR-004 can report it. Nothing got through,
but something tried. For the same reason XLR-005 may take a node for reachable
when others only tried to reach it.

**Direction without `is_reply`.** The higher port counts as the one that
opened. A pod that opens from a low port is then written as the peer. XLR-004
joins both directions, so nothing is hidden.

**After source NAT.** With kube-proxy replacement and iptables masquerading
Cilium reports a packet a second time, with the pod's identity and labels, the
node's address and no pod name. It is left out, and counted in the summary,
when a named pod of the same identity, which the export must hold, on that node
has a contact from the same source port to the same peer, port and protocol within a minute. Otherwise it
is counted as a pod without a name and the run exits 3. In the lab every copy
kept the source port. With BPF masquerading there is no copy.

**Services.** Cilium reports the backend a service connection goes to. The line
that still has the service address is a socket event and is ignored. A service
address that shows up in another line, inside `--cluster-cidr`, has no pod or
node and is not judged.

**Egress gateway is not supported.** A second node then reports the pod's
outgoing traffic, the pod's node can't be told, and the run exits 3.

**Exit code of `correlate`.** On contacts alone XLR-003 is not evaluated, and
XLR-002 and XLR-004 are degraded when there are outside peers or contacts
between tenants, so the run exits 3.
`--allow-skipped` accepts that. To have XLR-003 evaluated, give `correlate`
records with byte counts too, for example from NetObserv.

Exit 3 means something is missing: Hubble reported lost events or a node it
could not read, a line was cut or is not a Hubble event, a pod or node could
not be placed, or nothing was written. The output is then marked `partial`.
`--allow-skipped` accepts it.

### What has run

A kind cluster with a control plane and one worker, Cilium 1.20.6, the static
exporter and `hubble observe` against the relay, curl and nginx pods in two
namespaces. The exports converted with exit 0. The same cluster was also run
with kube-proxy replacement, once with iptables and once with BPF
masquerading. Lost events and unreachable
nodes did not happen there and are tested on made-up lines only. Not tried:
ClusterMesh, IPv6 traffic between pods, L7 policy,
encryption, and a cluster of real size.

Formats:
[observer.proto](https://github.com/cilium/cilium/blob/v1.20.6/api/v1/observer/observer.proto),
[flow.proto](https://github.com/cilium/cilium/blob/v1.20.6/api/v1/flow/flow.proto).

## Changes

Adding an optional field keeps version 1. Renaming, removing or changing the
meaning of a field bumps `schemaVersion`.

## Names and addresses in a report

A report shows an address without its IPv6 zone, and a listed DNS name in
lower case without the trailing dot. A DNS name that is on none of your lists
reads `unlisted-name`, and the finding says how many different ones the
workload contacted (`unlistedNames`). One more name makes it another finding.
One name swapped for another cannot be seen.
