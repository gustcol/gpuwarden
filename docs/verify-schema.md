# Verify report schema

`gpuwarden verify --json <file>` writes one JSON document. The machine-readable
description is [verify.schema.json](verify.schema.json) (JSON Schema 2020-12).

## Compatibility

`schemaVersion` is `"1"`. Within a version we only add optional fields.
Renaming or removing a field, or changing what one means, gets a new version.
Read the version first and refuse versions you do not know.

## Fields

| Field | Type | Notes |
| --- | --- | --- |
| `schemaVersion` | string | `"1"` |
| `tool` | object | `name` (`gpuwarden`) and `version` |
| `cli` | string | `oc`, `kubectl`, or `docker` for `verify b1 --docker` |
| `platform` | string | `kubernetes`, `openshift` or `host` (docker mode) |
| `runId` | string | Run id in the pod labels; empty in docker mode |
| `node` | string | The node given with `--node`, `host` in docker mode, or empty |
| `kept` | boolean | `--keep` was used |
| `startedAt`, `finishedAt` | string | RFC 3339, UTC |
| `probes` | array | One entry per probe, in the order run |
| `summary` | object | `pass`, `leak`, `inconclusive` counts |
| `exitCode` | integer | `0` all pass, `1` a leak, `4` inconclusive (1 wins over 4) |

A probe has `id` (`B1` to `B8`), `name`, `verdict` (`PASS`, `LEAK`,
`INCONCLUSIVE`), `reason`, and `broken` and `isolated`, each `outcome`
(`FOUND`, `NOT_FOUND`, `ERROR`), `detail`, `namespaces` and `node` (the node
the run used, when known). Only `outcome`, `detail` and `namespaces` are
required in `broken` and `isolated`; `node` is optional, and `gpuwarden report
--verify` accepts a file that has none. This build always writes it. `broken` and `isolated` are omitted when the probe
refused to run (B1 without a GPU).

Exit code 2 (usage error, cluster unreachable) writes no report.

## B7 fields

`broken` and `isolated` of B7 may carry `sharedGpu`, with the outcome of each
of its two parts. It is absent when a run stopped before both were judged.

| Field | Type | Notes |
| --- | --- | --- |
| `sharedGpu.memory` | string | `FOUND`, `NOT_FOUND` or `ERROR` |
| `sharedGpu.fault` | string | `FOUND`, `NOT_FOUND`, `ERROR`, or `NOT_RUN` without `--allow-fault` |
| `sharedGpu.mpsMode` | string | `single-user`, `multi-user`, `unknown`, or `none` when the holder was no MPS client. Absent when the processes were not listed |
| `sharedGpu.nonzeroBytes` | integer | Bytes tenant B read in newly allocated memory that were not 0 |

In `broken`, `FOUND` means the probe can see that kind of leak. In `isolated`,
`FOUND` is the leak. B7 also sets `gpu` and `writerGpuUuid` as B1 does.

## B8 fields

`broken` and `isolated` of B8 may carry `metadata`. It never holds any part of
an answer.

| Field | Type | Notes |
| --- | --- | --- |
| `metadata.address` | string | Where the pod asked: `169.254.169.254:80` in `isolated`, the fake service in `broken` |
| `metadata.reachable` | boolean | Something accepted the connection |
| `metadata.paths[].path` | string | One of the fixed paths B8 asks for |
| `metadata.paths[].status` | integer | HTTP status, `0` when no HTTP/1.x status came back |
| `metadata.paths[].looksLike` | array | `user data`, `password`, `key`, for a readable answer. Found by patterns, so empty does not mean there is no secret |

## Optional B1 fields

`broken` and `isolated` of B1 may carry these. All are optional and absent for
other probes.

| Field | Type | Notes |
| --- | --- | --- |
| `gpu` | object | The GPU the reader (isolated) or the self-test (broken) used. Every member is optional: `name`, `driverVersion` (nvidia-smi), `cudaDriverVersion` (CUDA API, for example `12.6`), `uuid`, `migMode` (`enabled`, `disabled`, `unsupported`), `migDevice` (the MIG device UUID, when exactly one was visible) |
| `writerGpuUuid` | string | GPU UUID the writer reported (isolated only) |
| `writerMigDevice` | string | MIG device the writer used, on a MIG GPU (isolated only) |
| `readerAttempts` | integer | How many readers ran to land on the writer's GPU (isolated only) |

When writer and reader never share a GPU, `outcome` is `ERROR` and the probe
verdict is `INCONCLUSIVE`; `detail` says so.
