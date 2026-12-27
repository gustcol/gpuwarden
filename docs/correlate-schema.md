# Correlate report schema (version 1)

`gpuwarden correlate --format json` prints one JSON document, and
`--json <file>` writes the same document to a file. The machine-readable
description is [correlate.schema.json](correlate.schema.json) (JSON Schema
2020-12). The rules are described in [CORRELATE.md](CORRELATE.md).

## Compatibility

`schemaVersion` is `"1"`. Within a version we only add optional fields.
Renaming or removing a field, or changing what one means, gets a new version.
Read the version first and refuse versions you do not know.

## Fields

| Field | Type | Notes |
|---|---|---|
| `schemaVersion` | string | `"1"` |
| `tool` | object | `name` (`gpuwarden`) and `version` |
| `skewSeconds` | number | the `--skew` used for joins on time |
| `layers` | array | one entry per layer, in the order scheduler, gpu, network, host |
| `rules` | array | one entry per rule, in id order. XLR-006 is there only when `--lists` holds GPU shares, and its `scenario` is `waste`. XLR-020 to XLR-022 are there only with `--rdma`; the `scenario` of XLR-022 is `fault`. XLR-007 and XLR-030 are there only with `--events`. XLR-040 reads heartbeat records and is `not_evaluated` without them |
| `findings` | array | most severe first; empty when there are none |
| `hints` | array of strings | only when there is something to say: how a setting of the run could be wrong. No finding, no change of the exit code |

A layer has `layer`, `status` (`present`, `degraded`, `absent`, `empty`,
`unreadable`), `records`, and optionally `sources` (which of `telemetry`,
`sacct`, `flows`, `slurm-metrics` were given for it), `reason` and `notes` (rows that were
left out, values that were cut). `degraded` means the layer is used, but an
input given for it could not be read or rows of it were left out. The host
layer is also `degraded`, or `unreadable`, when the agent could not read every
process, and then has `unreadPods` (namespace/pod).

A rule has `id`, `scenario`, `title`, `status`, `findings` (a count), and
optionally `reason`, `notes` and `notApplicable`. `notApplicable` lists
checks that cannot run on some nodes by design, as the operator declared with
`--slurm-nodes`. It is kept apart from what is missing and does not make the
rule degraded. The states are:

- `evaluated`: every layer the rule reads was read in full, the layers cover
  the same nodes and time, and the rule could judge every record.
- `degraded`: the rule ran, but one of those does not hold. `reason` lists
  every cause, separated by semicolons.
- `not_evaluated`: a layer the rule needs is missing. `reason` says which.

Only `evaluated` is a clean result. The report is incomplete, and the command
exits 3, when any rule is not `evaluated` or any layer is `degraded` or
`unreadable`. `notes` of a rule are for information, for example records
allowed by name only.

A finding has:

| Field | Type | Notes |
|---|---|---|
| `id`, `scenario`, `title` | string | the rule |
| `severity` | string | `low`, `medium` or `high`: one, two, or three and more layers of evidence. XLR-007 [counts differently](CORRELATE.md#stolen-accounts-xlr-007) |
| `confidence` | number | 0 to 1; a fixed value per case, not a calibrated probability |
| `entities` | object | what the finding is about. Any of `node`, `tenant`, `job`, `namespace`, `pod`, `podUid`, `gpu`, `pid`, `process`, `device`, `counter`, `peer`, `peerTenant`, `peerJob`, `user` (XLR-007 only), `unlistedNames`; fields that do not apply are left out. A peer that is a DNS name on none of your lists reads `unlisted-name`, and `unlistedNames` says how many such names the workload contacted |
| `window` | object | `start` and `end` of the evidence, RFC 3339, UTC |
| `detectableAt` | string | time of the record that completed the evidence |
| `evidence` | array | one entry per layer and reason, see below |
| `notes` | string[] | optional, for example why the severity was capped |

An evidence entry has `layer`, `reason`, `records` (how many source records
support the reason) and `refs` (up to five of them as `file:line`, the file
being the base name of the input). When the evidence is that a record is
missing, `records` is 0 and `refs` point at nearby records for context.

Names in the report (pods, processes, nodes, peers) are copied from the
input. They are data, not trusted text: escape them before you show them.

## Example

From `tools/synth -scenario s3-obvious -seed 1`, run without flows and cut
to two rules and one finding:

```json
{
  "schemaVersion": "1",
  "skewSeconds": 30,
  "layers": [
    { "layer": "scheduler", "status": "present", "records": 7204, "sources": ["telemetry", "sacct"] },
    { "layer": "gpu", "status": "present", "records": 8993, "sources": ["telemetry"] },
    { "layer": "network", "status": "absent", "records": 0, "reason": "no input was given for this layer" },
    { "layer": "host", "status": "present", "records": 6473, "sources": ["telemetry"] }
  ],
  "rules": [
    { "id": "XLR-001", "scenario": "S3", "title": "GPU use without a matching allocation", "status": "evaluated", "findings": 1 },
    { "id": "XLR-003", "scenario": "S4", "title": "Large outbound data volume", "status": "not_evaluated", "reason": "needs the network layer (network is absent)", "findings": 0 }
  ],
  "findings": [
    {
      "id": "XLR-001",
      "scenario": "S3",
      "title": "GPU use without a matching allocation",
      "severity": "high",
      "confidence": 0.85,
      "entities": { "node": "gpu-node-2", "tenant": "tenant-g", "namespace": "tenant-g", "pod": "web-g", "gpu": "3", "pid": 1873, "process": "python3" },
      "window": { "start": "2026-03-02T12:07:05Z", "end": "2026-03-02T17:59:05Z" },
      "detectableAt": "2026-03-02T12:09:05Z",
      "evidence": [
        { "layer": "scheduler", "reason": "the pod inventory lists tenant-g/web-g on gpu-node-2 with no GPU request", "records": 1, "refs": ["telemetry.jsonl:14"] },
        { "layer": "gpu", "reason": "GPU memory or utilization was attributed to the pod in 353 samples", "records": 353, "refs": ["telemetry.jsonl:11267", "telemetry.jsonl:14083", "telemetry.jsonl:16862", "telemetry.jsonl:19766", "telemetry.jsonl:22650"] },
        { "layer": "host", "reason": "process python3 held an NVIDIA device in 353 rounds", "records": 353, "refs": ["telemetry.jsonl:11268", "telemetry.jsonl:14084", "telemetry.jsonl:16863", "telemetry.jsonl:19767", "telemetry.jsonl:22651"] }
      ]
    }
  ],
  "tool": { "name": "gpuwarden", "version": "0.5.0-dev" }
}
```
