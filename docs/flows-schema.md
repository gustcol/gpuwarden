# Flow record schema (version 1)

`gpuwarden correlate --flows <file>` reads network flows as JSON lines: one
JSON object per line, UTF-8. The machine-readable schema is
[flows.schema.json](flows.schema.json).

GPUWarden has no collector that writes this format. It is a small format of
our own, defined so that the cross-layer rules have a network layer to read.
You have to convert what your network gives you (a CNI flow log, conntrack
accounting, switch flow export) into it. That conversion was only done for
the synthetic recordings of `tools/synth`.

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

## Changes

Adding an optional field keeps version 1. Renaming, removing or changing the
meaning of a field bumps `schemaVersion`.
