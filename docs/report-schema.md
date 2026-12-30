# JSON report schema

`gpuwarden scan --json <file>` writes one JSON document. The layout is
versioned with `schemaVersion`. The machine-readable description is
[report.schema.json](report.schema.json) (JSON Schema 2020-12), and the
output for `test/fixtures/bad` is frozen in
`pkg/report/testdata/bad.golden.json`.

## HTML view

`gpuwarden scan --html <file>` and `gpuwarden report --from <json> --html <file>`
render the same report as a single self-contained HTML page (no external
requests, prints cleanly). It is built from the report model, so it always
agrees with the JSON, but only the JSON is the stable contract. The HTML layout
may change without a `schemaVersion` bump; do not parse it. `gpuwarden report`
refuses any `schemaVersion` other than `"1"`. The page shows a GPU inventory
table, and with `--verify <verify.json>` (a `gpuwarden verify --json` file, see
[verify-schema.md](verify-schema.md)) a probe results section with each probe's
verdict, control and isolated outcomes, and reason.
`pkg/report/testdata/bad.golden.html` freezes the page for `test/fixtures/bad`
and is refreshed by the same `-update` flag.

## Compatibility

`schemaVersion` is `"1"`. Within a version we only add optional fields and new
rule ids. Renaming or removing a field, or changing what one means, gets a new
version. Read the version first and refuse versions you do not know.
[EMBEDDING.md](EMBEDDING.md) has the full contract for programs that read the
report: exit codes, what can change, how to recognize a finding again, and how
rules are retired.

Consumers of `schemaVersion` `"1"` must ignore fields they do not know. Later
builds add optional fields (`cluster`, `inventory`, `notes`, `title` in the
catalogue and new `scope` fields were all added this way). For that reason
`report.schema.json` does not set `additionalProperties: false` on any object.
A validator pinned to a closed copy of the schema will reject newer reports;
use the schema in this repository, or open the objects in your copy.

## Fields

| Field | Type | Notes |
| --- | --- | --- |
| `schemaVersion` | string | `"1"` |
| `tool` | object | `name` (`gpuwarden`) and `version` |
| `source` | object | `type` is `dir` or `live`. `location` is the directory, or the CLI used (`oc`, `kubectl`, or `scontrol` for a Slurm scan) |
| `platform` | string | `kubernetes`, `openshift`, `slurm` or `unknown` |
| `platformSource` | string | `flag`, `api-discovery`, `scc-objects`, `no-scc-api` or `undetermined`. Always `flag` for Slurm |
| `skippedRules` | array | Rules that did not run, sorted by id. Each has `ruleId`, `reason` (`platform`, `not-collected` or `no-claim`) and `detail`. `platform` also covers GPW-114 on a Slurm release older than 25.11, and GPW-115 to GPW-119 when the config file of the tool is not in the input and nothing shows the tool is in use. A rule that ran but did not judge some namespaces is not listed here, see `notes` |
| `notes` | array | Optional, left out when empty. Rules that ran but did not judge some namespaces, a component version or a setting. Each has `ruleId`, `reason` (`cilium-not-evaluated`: a Cilium policy guards the namespaces and GPUWarden does not evaluate it), `namespaces` (sorted) and `detail`; `version-unknown`: GPW-056 or GPW-113 could not read or judge a version, `namespaces` is empty and `detail` names the component; `setting-unknown`: a Slurm rule, or a confidential computing rule under a claim, did not find a value it needs or does not know it, or an encryption or secondary network rule met a value of the wrong type, `namespaces` is empty and `detail` names it; `not-judged`: an encryption, secondary network or two scheduler (GPW-081) rule could not judge something, or it is not known whether confidential computing is claimed, which does not make the scan incomplete. `not-covered`: a setting is on and `detail` says what it does not cover. `release-unchecked`: the Slurm release is not one the rules were checked against, `namespaces` is empty. Not skips. GPW-115 to GPW-119 use `setting-unknown` for a file or value they could not judge, `not-judged` for permissions that no config file holds and `not-covered` for `ecl.toml`. Only `setting-unknown` makes the scan incomplete; `partition-file`: an InfiniBand scan found `partition_config_file` in `opensm.conf`, and `detail` names the path `partitions.conf` was read as a copy of |
| `skippedInputs` | array | Optional, left out when empty. Manifest files of a `--dir` scan that were not read (dangling symlink, symlink out of the scanned directory, unreadable, not valid YAML or YAML with more than one meaning), list items and objects that could not be read or have only one of `kind` and `apiVersion`, and a `--namespace` that no object is in. Each has `path` (relative to the directory, or the `--namespace` option) and `reason`. Any entry makes the scan incomplete (exit 3) |
| `ignoredFiles` | object | Optional, left out when there are none. Files of a `--dir` scan with a document that has neither `kind` nor `apiVersion`, such as a Helm `values.yaml`, or with a Helm `Chart.yaml` or `index.yaml`, or a `kustomization.yaml` with only one of the two: `count` and `examples` (at most 5 paths). Information only, the scan stays complete |
| `skippedNamespaces` | object | Optional, left out when nothing was skipped. System namespaces that no rule looked at: `resources` (how many objects are in them) and `namespaces` (sorted). In a `--dir` scan only namespaces named with `--system-namespaces` can be here |
| `startedAt`, `finishedAt` | string | RFC 3339, UTC |
| `catalogue` | object | `ruleCount`, `bySeverity`, and `rules`: id, severity, platforms and `applied` for each rule, and `check`, the built-in check it ran |
| `summary` | object | `resources` in scope (see below), `findings` count, `bySeverity` (all four keys always present) |
| `scope` | object | What the operator told the scanner. A Kubernetes or OpenShift scan always has it, with `namespace` (the value of `--namespace`, empty when not limited). Other scans leave it out when nothing was declared. All fields are optional: `namespace`, `platformNamespaces` (sorted namespaces declared to be platform components, from `--platform-namespaces`, `--config` or `--profile`; still scanned, but not judged as tenants by GPW-034 to 039, 042, 048 to 054, 056 to 066, 068, 072, 078, 079, 081, 082, 091 and 092, and GPU sharing configs in them count for GPW-009, 045, 047 and 081), `slurmNamespaces` (sorted namespaces declared to hold a Slurm cluster and no Kubernetes tenant, from `--slurm-namespaces` or `--config`; those that hold a Slurm cluster are not judged in them by GPW-011 to 013, 034, 039, 041, 045 and 081), `platformSubjects` (sorted users and groups declared with `--platform-subjects` or in the config file; only the tenant label check reads them), `systemNamespaces` (names and globs from `--system-namespaces`, not tenants and not scanned), `tenantNamespaces` (when set, only these names or globs are tenants), `tenantGrouping` (only when a tenant label or map was given, see below), `gpuDrivers`, `confidentialNamespaces`, `confidentialHandlers`, `ordinaryHandlers`, `failOn` (effective threshold, recorded only when `--fail-on` or the config file set it, not for the default), `profile`, and `cluster` with `server` (API server URL) and `context` for a live scan. The effective values are recorded after the config file, profile and flags are combined. The kubeconfig path is not recorded |
| `slurmQuieted` | array | Optional, left out when empty. The findings that `--slurm-namespaces` kept out of `findings`: `ruleId`, `kind`, `namespace` (left out for cluster objects), `name` and `message` |
| `findings` | array | Always an array, `[]` when clean |
| `cluster` | object | Optional, see below |
| `inventory` | object | Optional, see below |

A `notes` entry with reason `setting-unknown` means a rule could not
judge a setting it needs, and the scan is incomplete (exit 3). `release-unchecked` means
the rule ran on a Slurm release it was not checked against. See
[the guide](GUIDE.md#slurm).

`catalogue.rules[].title` is the rule title. It was added without a version
change, so a report written by an older build has none.

## Cluster and inventory

Both blocks are optional and Kubernetes and OpenShift scans only.

`cluster` is left out when nothing is known. All of its fields are optional:
`kubernetesVersion` (the API server `gitVersion`, from one read only
`get --raw=/version` call during a live scan), `nodeCount` (Node objects read, left
out when there were none) and `gpuOperatorVersion` (the image tag of the
`gpu-operator` Deployment in a GPU operator namespace). The ClusterPolicy status
holds only a state, no version, so the Deployment is used.

`inventory.nodes` has one entry per GPU node, sorted by name, and is left out
when the scan read no GPU node. A node is a GPU node when it advertises a GPU
resource in `status.allocatable`, has the label `nvidia.com/gpu.product`, or
has DRA devices in a ResourceSlice of the NVIDIA driver. Each entry has:

| Field | Notes |
| --- | --- |
| `name` | Node name |
| `gpuProduct` | Label `nvidia.com/gpu.product`, left out when unset |
| `gpuCount` | Label `nvidia.com/gpu.count` when set, else the allocatable GPU count |
| `countSource` | `node-labels`, `allocatable` or `resourceslice`. Allocatable counts slices on a MIG or time-sliced node |
| `mode` | `exclusive`, `mig:<profile or strategy>`, `time-slicing xN`, `mps xN`, `dra` or `unknown` |
| `modeSource` | `node-labels`, `allocatable`, `sharing-config` (the cluster wide device plugin config), `resourceslice` or `none` |
| `namespaces` | Tenant namespaces with a running pod on the node that asks for a GPU. Platform namespaces are left out |

The mode is tried in this order: MIG profiles in allocatable, then the labels
`nvidia.com/mig.strategy`, `nvidia.com/mig.config`,
`nvidia.com/gpu.sharing-strategy` and `nvidia.com/gpu.replicas`, then DRA
ResourceSlices, then the parsed device plugin config (only when it names a
single sharing strategy and replica count). `exclusive` is reported only when
something says so: a label, or a parsed config that does not share. A node with
no evidence is `unknown`, not `exclusive`. The label names are in
`pkg/report/inventory.go`, marked "confirm on lab cluster".

A finding's `severity` is the rule's, except that GPW-052 reports a Kueue ClusterQueue with an empty `namespaceSelector` as `medium` while the rule is `high`.
A finding has `ruleId`, `severity` (`critical`, `high`, `medium`, `low`),
`title`, `namespace`, `resource` (`kind`, `namespace`, `name`, `apiVersion`), `message`,
`remediation` and `controls`. `resource.namespace` is an empty string for
cluster scoped objects such as Namespaces and SCCs. The top level `namespace`
is the tenant namespace the finding affects, for grouping by tenant: the
object's namespace, the object's own name for a Namespace or Project, and,
for a ClusterRoleBinding or SCC finding, the namespace of the tenant
ServiceAccount (or `system:serviceaccounts:<ns>` group) that holds the grant.
The same holds for the cluster scoped objects of the newer rules: a webhook
served from a tenant namespace (GPW-034), a validating webhook that does not
cover a tenant namespace (GPW-039, one finding per namespace), a ClusterPolicy
or a platform device plugin DaemonSet whose GPU sharing
config affects the tenant namespaces that use GPUs (GPW-035 to GPW-037), and a
Node that runs pods of several tenants (GPW-038), or whose GPU labels say the
GPUs are shared (GPW-048) or whose MIG layout is not applied (GPW-049), each get
one finding per tenant namespace, with the same message. GPW-050 and GPW-051
report on the Namespace (or the claim) and name that namespace.
When that is several namespaces the scanner emits one finding per namespace,
and each message lists only the grantees in that namespace plus any broad
ones. A grant that also reaches everyone (for example `system:authenticated`)
gets one more finding with an empty `namespace` and only the broad grantees in
its message. `--namespace` keeps those, since they reach every tenant. `remediation` and
`controls` are always present, possibly empty. `fingerprint` names the same
finding in every scan, see
[EMBEDDING.md](EMBEDDING.md#the-same-finding-in-two-scans). Reports written
before the field was added don't have it. `unconfirmed` is only there, and true,
when the finding says that something is missing and it may be in input that was
not read.

`differingPods` is only there when pods were merged into the finding although
they differ from the template in scheduling, resources or an annotation that no
rule or runtime is known to read, or hold a token volume that could not be
checked because the ServiceAccount was not read: `count`, and `pods`, at most five,
each with its `name`, the `fields` that differ (paths, never values, at most
eight) and `omitted`, the number of fields left out. See
[the guide](GUIDE.md) for what may differ. It is not part of the message or the
fingerprint.

Findings of GPW-300 to GPW-309, GPW-320 to GPW-323 and GPW-130 also have `evidence`: `configured` for a setting somebody wrote, `node-reported` for something a component on the node wrote. Neither is attestation, and the message ends with the same words.

Webhook rules report one finding per webhook configuration, not per webhook:
webhooks of one configuration that trip GPW-030 to GPW-033, GPW-040 and GPW-041 the same
way are listed together in the message, and GPW-034 gives one finding per
configuration and service namespace.

## What `summary.resources` counts

Without `--namespace` it is every object the scan collected. With
`--namespace <ns>` it is what the report actually covers: the objects in that
namespace, the Namespace (or Project) object itself, and the cluster scoped
objects (ClusterRoleBindings, ClusterRoles, SCCs, webhooks, nodes). The cluster
scoped ones are read in full because a grant anywhere can reach the namespace.
Objects in other namespaces are not counted, even though the scan may have read
them.

With `--namespace` a live scan reads two more things in every namespace, for
the rules that compare tenants (GPU sharing and node rules such as GPW-035 to
GPW-038, and the secondary network rules GPW-059 to GPW-061): pods,
NetworkAttachmentDefinitions, MultiNetworkPolicies and DaemonSets (nodes,
ConfigMaps and ClusterPolicy are read cluster wide anyway). The rules run on all of it, then only the findings that name the
requested namespace are kept. Those extra objects are not in
`summary.resources`. If the cluster-wide read is refused, `skippedRules` lists
the rules that lost their input with reason `not-collected` and the scan exits 3; the
namespace's own pods are still scanned by the other rules.

## Tenant grouping

`scope.tenantGrouping` is present when the operator gave a tenant label or a
tenant map. It has `label` (the label key, left out with a map only), `map`
(true when a map was given), `joinedNamespaces` (how many namespaces share a
tenant with another one), `tenants` (each tenant with two or more namespaces:
`name`, `namespaces`), `apart` (namespaces that were named a tenant and left on
their own: `namespace`, `reason`), `unmatched` (entries of the map that match no
tenant namespace), `removed` (rule id to the number of findings that grouping
took out; `null` when they were not counted) and `labelNotUsed` (why no
namespace was grouped by its label, left out otherwise). Tenant names come from the label
values or the map. The reason texts can change. Finding fields and fingerprints
do not change with grouping; GPW-035 to 038, 048, 058, 059, 065, 068, 091 and 092 report
fewer findings.

## Order

Findings are sorted by severity (critical first), then rule id, `namespace`,
`resource.namespace`, kind and name, with the message as the last tie breaker. Catalogue rules are
sorted by id and object keys are written in alphabetical order, so the same
input gives the same bytes apart from the timestamps. The text output on the
terminal keeps its own order and is not covered by this schema.

## Tool version

`tool.version` is what `gpuwarden version` prints: `0.7.0-dev+<short commit>`
for a `make build` from a checkout (`.dirty` is added when the tree has
changes), and the tag itself (for example `v0.1.0`) for a release build.

## Platform

`platform` says which rules ran. A rule with a `platforms` list that does not
contain the scan's platform is skipped with reason `platform`. That is
informational: the rule does not apply here, nothing is missing. The same
value also decides which namespace names are system namespaces (`openshift`
and `openshift-*` only on OpenShift).

The platform comes only from things a tenant cannot set. With `--platform
openshift` or `kubernetes` it is that value (`platformSource` is `flag`;
`--openshift` is an alias for `--platform openshift`). With `auto`, the
default:

- A live scan is `openshift` when the cluster serves the
  `security.openshift.io` API (`api-discovery`), or when SCC objects were
  read (`scc-objects`). Otherwise it is `kubernetes` (`no-scc-api`).
- A `--dir` scan is `unknown` (`undetermined`) and every rule runs. SCCs among
  the manifests do not change that. Reports from older builds could say
  `openshift` with `scc-objects` here.

Labels, annotations and apiVersions on workloads or namespaces are never
used, since tenants write them.

## Slurm scans

`gpuwarden scan --slurm` and `--slurm-dir` use the same layout with
`platform: "slurm"` and rule ids from GPW-100. `source.type` is `live` (location
`scontrol`) or `dir` (the saved output directory). In a finding, `resource.kind`
is one of `SlurmConfig`, `SlurmPartition`, `SlurmNode`, `SlurmCgroupConf` or
`SlurmGresConf`, `resource.name` is the partition or node name (`slurm` for the
cluster wide config, `cgroup.conf` for that file), and `namespace` is empty.
GPW-110 has one finding for each node. From six nodes on, the text output and the
HTML page show them as one line, while the counts stay those of the JSON report.
`skippedRules` uses `not-collected` when a source could not be read. The
`slurm` platform value and `slurm` in a rule's `platforms` were added without
changing `schemaVersion`: reports written before stay valid. The frozen output
for `test/fixtures/slurm/bad` is `pkg/report/testdata/slurm-bad.golden.json`.

## InfiniBand scans

`gpuwarden scan --fabric-dir` uses the same layout with `platform: "fabric"`
and rule ids from GPW-200. `source.type` is `dir`. In a finding,
`resource.kind` is `InfiniBandPartition` (name is the P_Key),
`InfiniBandPort` (name is the table label or the port GUID),
`InfiniBandPortTables` or `OpenSMConfig`. Key values are not part of the
report. The `fabric` value of `platform` and of a rule's `platforms` was added
without changing `schemaVersion`.

`gpuwarden scan --ufm-dir` uses the same layout with rule ids GPW-201 and
GPW-202. Its findings are on `InfiniBandPartition` and `OpenSMConfig` (the
subnet manager settings UFM reports).

## NFS scans

`gpuwarden scan --nfs-dir` uses the same layout with `platform: "nfs"` and rule
ids GPW-073 to GPW-077. `source.type` is `dir`. In a finding, `resource.kind` is
`NFSExport`, `resource.name` is the exported path and `namespace` is empty. A
path too long to show is cut and followed by part of its hash. GPW-076 is one
finding on an `NFSServer` named `nfs-server`. What a declared administration
host was let off is in `notes` with reason `not-covered`. The
`nfs` value of `platform` and of a rule's `platforms` was added without changing
`schemaVersion`.

## Lustre scans

`gpuwarden scan --lustre-dir` uses the same layout with `platform: "lustre"` and
rule ids GPW-083 and GPW-084. `source.type` is `dir`. In a finding,
`resource.kind` is `LustreServer` with the name `lustre` when nodemaps are off,
and `LustreNodemap` with the name of the nodemap when they are on. `namespace`
is empty. The `lustre` value of `platform` and of a rule's `platforms` was added
without changing `schemaVersion`.

A file system of Amazon FSx for Lustre has `resource.kind`
`FSxLustreFileSystem` and its file system ID as the name.

## NVLink scans

`gpuwarden scan --nvlink-dir` uses the same layout with `platform: "nvlink"` and
rule ids GPW-088 and GPW-089. `source.type` is `dir`. In a finding,
`resource.kind` is `NVLinkPartition`, `resource.name` is the partition ID and
`namespace` is empty. The `nvlink` value of `platform` and of a rule's
`platforms` was added without changing `schemaVersion`.

## KVM host scans

`gpuwarden scan --libvirt-dir` and `--proxmox-dir` use the same layout with
`platform: "kvm"` and rule ids GPW-401 to GPW-409. `source.type` is `dir`. In a
finding, `resource.kind` is `KVMGuest`, `KVMIOMMUGroup` or `KVMStorage`.
`resource.name` is the UUID or ID of the VM, the lowest PCI address of the
devices in the group, or an identifier made from the disk. `namespace` is
empty. The `kvm` value of `platform` and of a rule's `platforms` was added
without changing `schemaVersion`.

## BlueField scans

`gpuwarden scan --bluefield-dir` uses the same layout with `platform:
"bluefield"` and rule ids GPW-085 to GPW-087. `source.type` is `dir`. In a
finding, `resource.kind` is `BlueFieldCard` and the name is the `<card>` part
of the file names. `namespace` is empty. The `bluefield` value of `platform`
and of a rule's `platforms` was added without changing `schemaVersion`.

## Skipped rules

`skippedRules` has three kinds of entries. It means "did not run".

- `platform`: the rule is for the other platform. The scan is not incomplete.
- `no-claim`: the rule checks confidential computing and nothing in the input
  claims it. The scan is not incomplete.
- `not-collected`: the rule needs a kind the collector could not read, for
  example NetworkPolicy, ResourceQuota, Roles or SCCs when the login may not
  list them. The rule did not run, so a clean result says nothing about it.
  The scanner exits 3 for this unless `--allow-skipped` is given.

A rule that ran but could not judge some namespaces (Cilium policies, which
GPUWarden does not evaluate) is not in `skippedRules`. It is in `notes`, with
the namespaces, and keeps `"applied": true`.

Rules that did not run have `"applied": false` in the catalogue summary. A
rule that ran on partial input (GPW-017 without ServiceAccounts) is listed in
`skippedRules` as `not-collected` with a detail saying so, but keeps
`"applied": true`.

## Example

```json
{
  "schemaVersion": "1",
  "tool": { "name": "gpuwarden", "version": "0.5.0-dev+0a067e0" },
  "source": { "type": "dir", "location": "test/fixtures/bad" },
  "platform": "unknown",
  "platformSource": "undetermined",
  "skippedRules": [
    { "ruleId": "GPW-025", "reason": "platform", "detail": "applies to openshift only, scan is kubernetes" }
  ],
  "startedAt": "2026-01-02T03:04:05Z",
  "finishedAt": "2026-01-02T03:04:07Z",
  "catalogue": {
    "ruleCount": 38,
    "bySeverity": { "critical": 8, "high": 16, "low": 2, "medium": 12 },
    "rules": [
      { "id": "GPW-001", "severity": "critical", "platforms": ["kubernetes", "openshift"], "applied": true }
    ]
  },
  "summary": {
    "resources": 19,
    "findings": 1,
    "bySeverity": { "critical": 1, "high": 0, "low": 0, "medium": 0 }
  },
  "findings": [
    {
      "ruleId": "GPW-001",
      "severity": "critical",
      "title": "Pod shares the host IPC namespace",
      "namespace": "tenant-bad",
      "resource": { "kind": "Pod", "namespace": "tenant-bad", "name": "host-namespaces", "apiVersion": "v1" },
      "message": "pod shares the host IPC namespace",
      "remediation": "Remove hostIPC. Tenants that share host IPC can read each other's shared memory segments.",
      "controls": ["tenant-isolation/ipc"],
      "fingerprint": "v1:8c0cbd141b51582c02041d223157f7a9d9fb6793d59b8e6fe674b3db66a4dc81"
    }
  ]
}
```

The example is shortened: a real report lists every rule in `catalogue.rules`.

## Changing the output on purpose

The golden test fails when the report changes. If the change is intended,
run `go test ./pkg/report -update`, read the diff, and bump `schemaVersion`
if the change is not backward compatible.
