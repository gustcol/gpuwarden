# Flow record schema (version 1)

`gpuwarden correlate --flows <file>` reads network flows as JSON lines: one
JSON object per line, UTF-8. The machine-readable schema is
[flows.schema.json](flows.schema.json).

GPUWarden has no collector that writes this format. It is a small format of
our own, defined so that the cross-layer rules have a network layer to read.
`gpuwarden flows` converts exports of the Network Observability operator into
it, see [NetObserv input](#netobserv-input). For any other source (conntrack
accounting, switch flow export) you have to convert it yourself. No conversion
has run on real flow data yet.

A record says that a source exchanged bytes with a peer during an interval.
The source is a pod (`node`, `namespace`, `pod`) or, without a pod, the node
itself, which is how traffic of Slurm jobs and of the host network is
written. One record per source, peer and interval is enough; both directions
of a conversation may be written, the rules merge them.

| Field | Type | Notes |
|---|---|---|
| `schemaVersion` | string | `"1"`, required |
| `type` | string | `"flow"`, required |
| `time` | string | start of the interval, RFC 3339, required |
| `durationSeconds` | number | length of the interval, 0 to 86400. XLR-003 spreads a record longer than an hour evenly over its duration, adds it to every window it overlaps, and counts it as not judged when it holds more than the limit in total. XLR-005 only counts a record that lies inside a silence as proof that the node was up |
| `node` | string | node of the source, required. Spell it as the agent and `sacct` do |
| `namespace`, `pod` | string | the source pod. Both or neither |
| `peer` | string | address or name of the other end. Needed for the beacon check of XLR-002 |
| `peerPort` | integer | 0 to 65535 |
| `peerScope` | string | `cluster` or `external`, required. The collector decides, for example from the pod and node address ranges |
| `peerNode` | string | for a cluster peer, its node |
| `peerNamespace`, `peerPod` | string | for a cluster peer that is a pod. Both or neither |
| `protocol` | string | for example `tcp` |
| `bytesOut` | integer | bytes from the source to the peer, 0 to 2^50, required |
| `bytesIn` | integer | bytes from the peer to the source, required |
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
gpuwarden correlate --telemetry agent.jsonl --flows flows.jsonl
```

The command is offline and read only. **It has not run on a live NetObserv
export.** It was written from the sources below (read on 2026-12-23) and
tested on invented records.

### What it reads

JSON lines with the field names of the
[flows format reference](https://github.com/netobserv/network-observability-operator/blob/main/docs/flows-format.adoc):

- messages of the Kafka exporter, one JSON object each
  ([encode_kafka.go](https://github.com/netobserv/flowlogs-pipeline/blob/main/pkg/pipeline/encode/encode_kafka.go));
- lines of `logcli query --output=jsonl`
  ([jsonl.go](https://github.com/grafana/loki/blob/main/pkg/logcli/output/jsonl.go)).
  Keep the labels: the operator moves `SrcK8S_Namespace`, `SrcK8S_Type` and
  others out of the line into Loki labels
  ([write_loki.go](https://github.com/netobserv/flowlogs-pipeline/blob/main/pkg/pipeline/write/write_loki.go)).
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
| Services | A service address is a cluster peer without a pod, so XLR-004 reports it as not resolved |
| Copies | See below |
| Conversation records | `_RecordType` other than `flowLog` is ignored: those records add up the bytes of the flow logs. An export with only conversation records gives nothing |
| Names | DNS names, MAC addresses, labels and everything else the format has no field for are dropped |

**The same packets appear more than once.** One agent counts a connection once
per node, on the first interface that saw it
([flows.c](https://github.com/netobserv/netobserv-ebpf-agent/blob/main/bpf/flows/flows.c)),
but the sending and the receiving node both report it. The converter takes the
records of one address and port pair and direction, and within a stretch of
overlapping time (with `--skew` of slack, 30s) it keeps the records of one
`AgentIP`, the one with the most bytes. This can count less than was sent. It
does not add two copies together, unless two nodes' clocks differ by more than
`--skew`. Without `AgentIP`, `FlowDirection` and the interfaces stand in for it.

**Node addresses.** NetObserv names host network pods after their node
([informers.go](https://github.com/netobserv/flowlogs-pipeline/blob/main/pkg/pipeline/transform/kubernetes/informers/informers.go)).
The outside interface of a node can also show pod traffic a second time, under
the node address after source NAT. The two cannot be told apart, and counting
the copy would add the pods' uploads to the node. So traffic between a node and
anything that is not a pod is left out by default and counted as not judged.
`--node-traffic ignore` declares it out of scope. `--node-traffic include`
writes it as node traffic.

### Sampling

The eBPF agent samples packets: with sampling 50, the operator's default, it
looks at one packet in 50 and does not scale the byte counts
([flows.c](https://github.com/netobserv/netobserv-ebpf-agent/blob/main/bpf/flows/flows.c),
[FlowCollector reference](https://github.com/netobserv/network-observability-operator/blob/main/docs/FlowCollector.md)).
The converter copies the counters as they are and writes `sampling` on every
record, so `correlate` reports its network rules as degraded. A record without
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
skipped ones by reason. Exit 0: everything was converted or held nothing to
judge, and nothing is sampled. Exit 2: usage error, or a file could not be read
or written, or the input mixes clusters. Exit 3: some records could not be
judged, or are sampled or unknown (`--allow-skipped` accepts that), or nothing
was written. Run `correlate` even after exit 3 if you like: the records carry
`sampling` and `partial`, so its report stays degraded.

### Limits

- Never run on a live export.
- Addresses are attributed by NetObserv at the time it saw them. A reused pod
  IP can be attributed to the wrong pod.
- A load balancer or ingress address has no Kubernetes object in the record. If
  it is not in `--cluster-cidr`, traffic to it from inside counts as external.
- Packet translation fields (`Xlat...`) are not read.
- A long connection is cut into one record per agent timeout. Small, regular
  pieces can look like the beacon XLR-002 searches for. Use `--known-peers`.
- At most 1 GiB per input file and 2,000,000 records per run
  (`--max-records`). Over the limit the run stops; it never truncates.
- One cluster per run.

## Changes

Adding an optional field keeps version 1. Renaming, removing or changing the
meaning of a field bumps `schemaVersion`.
