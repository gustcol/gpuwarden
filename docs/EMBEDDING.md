# Use GPUWarden inside another product

There are two ways. A Go program can import `pkg/scan`. Anything else can run
the `gpuwarden` command and read its JSON report. Both go through the same
code, and a test compares their findings.

Whichever you pick, one rule matters most: no findings only means something
when the scan was complete.

## As a Go library

```go
result, err := scan.Run(context.Background(), scan.Input{
	Manifests: []scan.Manifest{{Name: "trainer.yaml", Data: []byte(manifest)}},
}, scan.Options{Platform: "kubernetes"})
if err != nil {
	log.Fatal(err) // also when the scan is incomplete
}
for _, f := range result.Findings {
	if f.Severity.AtLeast(scan.SeverityHigh) {
		fmt.Println(f.RuleID, f.Severity, f.Object.Namespace+"/"+f.Object.Name, f.Message)
	}
}
```

Import `github.com/gustcol/gpuwarden/pkg/scan`. `Run` writes nothing to stdout
or stderr, never exits the process and keeps no state between calls. You can
call it from several goroutines, also with the same input. It reads files only
when you set `Input.Dir`.

### Incomplete scans

When something was not read or not checked, `Run` returns `ErrIncomplete` and
still gives you the result. It is the only error that comes with one. To use
the partial result, ask for it:

```go
if errors.Is(err, scan.ErrIncomplete) {
	// Other problems may exist, and a finding with Unconfirmed set may be wrong.
	for _, g := range result.Gaps {
		fmt.Println("gap:", g)
	}
} else if err != nil {
	log.Fatal(err)
}
```

`result.Complete` says the same if you store the result without the error.

A partial result can be wrong in both directions. Problems can be missing from
it. And a finding that says something is missing, such as "namespace has no
NetworkPolicy", can be false when the policy was in the file that didn't parse.
Those findings have `Unconfirmed` set when a gap could explain them. The others
rest on what the scan did read. One thing to keep in mind: the scan recognizes
the namespace of the GPU operator by the objects in it, and only with
`Options.FromCluster`. If those weren't read, that namespace can count as a tenant.

The library is stricter than the command here. These are also gaps:

- no Kubernetes objects at all
- an empty entry in `Input.Manifests`, or one with a document that isn't a
  Kubernetes object
- an object without `kind` or `apiVersion`. Go clients often leave both empty, so
  fill them in first. The items of a `PodList` and the like get theirs from the
  list.
- a list without readable items, and a pod or workload without containers
- a value the rules can't read, such as a `[]string` where JSON gives `[]any`
- a YAML map with more than 1,000 keys, or an object with more than a million
  values
- any name in `Input.NotCollected` or `Input.PartlyRead`
- a name in `Namespaces` or a pattern in `TenantNamespaces` that matches nothing
  in the input

In `Input.Dir`, documents that aren't Kubernetes objects are ignored: those with
neither `kind` nor `apiVersion`, such as Helm values or a `package-lock.json`, and
the files of Helm and Kustomize themselves (`Chart.yaml`, `index.yaml`,
`kustomization.yaml`). Any other document with only one of the two is a gap, and
so is a JSON patch.

Nothing in the input can switch a check off. A file that puts a privileged pod
into `kube-system` is checked like any other, and `SecurityContextConstraints` in
it don't choose the platform. Name the namespaces to leave out in
`Options.SystemNamespaces`. If you pass objects that you read from the API server
yourself, set `Options.FromCluster`: the library then treats system namespaces and
finished pods as `gpuwarden scan --live` does. Don't set it for anything that came
from a file or from a user.

`Options.TenantLabel` and `Options.TenantMap` say which namespaces belong to one
tenant (see "Tenants with several namespaces" in [GUIDE.md](GUIDE.md)). The
label is used only with `FromCluster`, and only when the objects show that
tenants cannot write it, so pass the Namespaces, the RBAC objects and, for
Capsule, the webhook configurations, and name in `NotCollected` what you could
not read. `Result.TenantGrouping` says what was grouped. `Result.SlurmQuieted` lists
the findings that `Options.SlurmNamespaces` kept out of `Result.Findings`.

`Gap.Reason` says for programs what kind of gap it is. Have a default case, a
later version can add one:

| Reason | Meaning |
| --- | --- |
| `unreadable` | a file, manifest or object could not be read |
| `not-whole` | an object lacks a part that rules need |
| `empty` | a manifest, or the whole input, holds no object |
| `not-collected` | you named the kind in `Input.NotCollected` or `Input.PartlyRead`; also given for each rule that needs it |
| `unknown-kind` | no rule knows this name in one of those two |
| `setting-unknown` | something in the input or the options claims confidential computing, and a rule for it could not judge a setting, or an encryption or secondary network rule met a value of the wrong type |
| `unknown-namespace` | a namespace or pattern in the options matches nothing |

Some workloads keep their pods where the rules don't look, for example a Volcano
`Job` with its `spec.tasks`. That is not a gap. The pods are checked when they are
in the input themselves, so for such workloads pass the running pods too.

`Run` can't know about objects you never mention. If you read a cluster
yourself, put every kind you failed to read in `Input.NotCollected`, and set
`Options.Platform`. The kind (`NetworkPolicy`) and the resource name
(`networkpolicies`) both work. A name that no rule knows could be a typo, so it
is a gap too and leaves every finding about something missing unconfirmed. If you
could read only some objects of a kind, for example because you may list
NetworkPolicies in three namespaces and not in the others, pass those and put the
kind in `Input.PartlyRead` instead. Its rules then run on what is there, while
`NotCollected` skips the rules that can't do without the kind. The
kinds the rules use are listed in
`deploy/scanner-rbac.yaml`. Every OpenShift cluster has
SecurityContextConstraints, so if you read none there, list that kind too.
Set `Options.FromCluster` and leave out ReplicaSets scaled to zero if you want the
same findings as `gpuwarden scan --live`.

`Result.Notes` says what a rule looked at and could not judge, for example a
secondary network of a CNI type the rules don't know (`not-judged`), or what an
encryption setting that is on leaves open (`not-covered`). Show these to people.
They don't make the scan incomplete.

The confidential computing rules run only when something claims it: a runtime
class, a node label, the GPU operator, or `Options.ConfidentialNamespaces`.
Without a claim their status is `RuleNotApplicable`, which is no gap. If you use
RuntimeClass handlers of your own, name them in `Options.ConfidentialHandlers` or
`Options.OrdinaryHandlers`.

### Large input

`Options.MaxBytes` (default 8 MiB of text) and `Options.MaxObjects` (default
250,000) stop a scan with `ErrTooLarge`. So do more than 500,000 findings or
256 MiB of finding messages. There is no partial result in that case.

Decoded YAML takes far more memory than its text. In our tests ordinary manifests
needed about 40 bytes of heap for each byte of text, and the worst text we could
write about 160. So the default can cost 1.3 GiB. Set `MaxBytes` to what your process can spare, and count every scan
that runs at the same time. `MaxBytes` doesn't cover `Input.Objects`, which are
in memory already.

The package never sets a memory limit for your process. Only the `gpuwarden`
command reads the limit of its container. In a container, set `GOMEMLIMIT` or
call `debug.SetMemoryLimit` yourself. `Run` uses several cores for part of the
work since 0.3.1.

`Run` stops when its context ends. It can't stop while one YAML document is
turned into objects, which takes a few seconds for the worst 8 MiB we could write.

## As a separate process

This example needs `jq`. It prints one line for each possible outcome.

```sh
out=$(mktemp -d) # a new directory: a failed scan writes no report
gpuwarden scan --dir "$MANIFESTS" --json "$out/report.json" >"$out/log" 2>&1
case $? in
0) echo "clean" ;;
1)
	if jq -e '.schemaVersion == "1"
		and all(.skippedRules[]; .reason == "platform" or .reason == "no-claim")
		and all((.notes // [])[]; .reason != "setting-unknown")
		and ((.skippedInputs // []) | length == 0)' "$out/report.json" >/dev/null
	then echo "findings"
	else echo "findings, and the scan is incomplete"
	fi ;;
3) echo "incomplete" ;;
*) echo "failed" ;;
esac
rm -r "$out"
```

### Exit codes of `gpuwarden scan`

| Code | Meaning | Report written |
| --- | --- | --- |
| 0 | Complete, and no finding at or above `--fail-on` (default `high`). There can be findings below it. | yes |
| 1 | At least one finding at or above `--fail-on`. The scan can be incomplete too, the report says so. | yes |
| 2 | Wrong usage, or the scan could not run. | no, or not usable |
| 3 | No such finding, but the scan is incomplete. | yes, except when the input held no Kubernetes objects |

When an input was skipped, a finding that says something is missing can be false,
as described above. Such a finding has `"unconfirmed": true` in the report. The
field is left out otherwise.

Treat any other code, or a process killed by a signal, as a failed scan. These
meanings don't change. With `--allow-skipped`, code 0 no longer means complete.
Don't use it unless you read the report.

`--namespace` with `--dir` is only a filter. A name that no object is in gives code
3, and the library reports it as a gap.

A scan is complete when every entry in `skippedRules` has the reason `platform`
or `no-claim`, no entry in `notes` has the reason `setting-unknown` (Slurm scans
have those, scans where something claims confidential computing, and files with a
value of the wrong type) and
`skippedInputs` is missing or empty. Treat a reason you don't know in
`skippedRules` as incomplete.

Only the JSON file and the exit code are for programs. The text on stdout and
stderr and the HTML page can change in any release. The report names your
namespaces and objects, so choose where you store it.

### What can change in the report

Read `schemaVersion` first and refuse a version you don't know. Within a version:

| Can change | Does not change |
| --- | --- |
| New optional fields anywhere | A field is not renamed, removed or given another meaning or type |
| New rules, so new findings on the same input | The meaning of a rule id |
| A rule gets more or less exact, or another severity | The four severities |
| Text of `title`, `message`, `remediation` and `detail` | Required fields stay required |
| New values of `platform`, `platformSource`, `notes[].reason` and `resource.kind` | The three reasons in `skippedRules` |

All fields are described in [report-schema.md](report-schema.md).

## The same finding in two scans

A fingerprint names a finding across scans. The library has it in
`Finding.Fingerprint` and the JSON report in `fingerprint`. Read it from there
and don't compute it: for some rules it uses a value that isn't in the report.
It is made like this:

1. Take these values, in this order: `ruleId`, the API group, `resource.kind`,
   `resource.namespace`, `resource.name`, `namespace`, and the problem. The API
   group is the part of `resource.apiVersion` before the slash, or an empty
   string when there is no slash.
2. The problem is the `message`. When the message also holds data that changes
   by itself, the rule gives a shorter text instead, see below.
3. Write each value as its length in UTF-8 bytes, a colon and the value, with
   nothing in between.
4. The fingerprint is `v1:` and the SHA-256 of that in lowercase hex.

For the finding in the example of [report-schema.md](report-schema.md#example):

```text
7:GPW-0010:3:Pod10:tenant-bad15:host-namespaces10:tenant-bad33:pod shares the host IPC namespace
v1:8c0cbd141b51582c02041d223157f7a9d9fb6793d59b8e6fe674b3db66a4dc81
```

It doesn't depend on the order of the input, the severity, the title or the
version of the API group. It does depend on the message, because the message
names the container, path or account. If you accept one finding on a pod, a
second problem on the same pod still shows up as new. When a release words a
message differently, its findings get new fingerprints. We avoid that and name
the rules in the release notes when it happens.

These rules use a shorter text, so a count or a list can change without a new
fingerprint:

| Rule | What tells two findings on one object apart |
| --- | --- |
| GPW-017 | the ServiceAccount |
| GPW-035, GPW-036, GPW-037 | the ConfigMap, its key and the shared resource |
| GPW-038 | nothing else, there is one per node and tenant |
| GPW-081 | nothing else, there is one per node |
| GPW-043, GPW-044 (no default deny) | the direction |
| GPW-045 | the GPU resource |
| GPW-048 | the sharing strategy |
| GPW-049 | the MIG layout and its state |
| GPW-050 | nothing else, there is one per namespace |
| GPW-052 (workload outside the queues) | nothing else |
| GPW-053 | whether authentication was turned off on purpose, and whether the Ray head can be reached from outside the cluster |
| GPW-058 | the network, and whether Multus refuses the pod |
| GPW-059 | the network segment. Each tenant on it has a finding of its own |
| GPW-054 | the grant, worded as in 0.2.0, which does not depend on the Kubernetes version |
| GPW-060 | trust or spoof checking |
| GPW-061 | nothing else, there is one per network and namespace |
| GPW-062 | the container and the setting: a variable, a group of limit variables or a mount |
| GPW-063 | the volume, its type, and for NFS the server and path |
| GPW-064 | the container and the switch, not the address or the protocols |
| GPW-065 | the product that shares the GPU |
| GPW-066 | the container and the server, not the port or the policy |
| GPW-067 | the container, not the port or the policy |
| GPW-068 | that the directory is shared, not with whom. There is one per volume and tenant |
| GPW-069 | that inline volumes are allowed |
| GPW-070 | the container |
| GPW-071 | the cluster ID |
| GPW-072 | the message, with the host path |
| GPW-078, GPW-079 | the subject, not the bindings or what they allow |
| GPW-080 | the daemon and the object it belongs to, not the policy |
| GPW-082 | the GPU resource |
| GPW-300 | the runtime class, or that there is none |
| GPW-301 | the runtime class and its handler |
| GPW-302 | the names of all the Kata annotations it reports, not their values |
| GPW-303 | nothing else, there is one per workload |
| GPW-304 | the state the node reports, and the mode it was asked for if that differs |
| GPW-305 | the state the node reports, not which node it is |
| GPW-306 | the `ccManager` setting, and its value for `defaultMode` |
| GPW-307 | the labels that show sharing |
| GPW-308 | nothing else, there is one per cluster |
| GPW-309 | nothing else, there is one per node |
| GPW-320, GPW-322 | the object that holds the setting. For kube-apiserver pods there is one per cluster |
| GPW-321 | the StorageClass, and the namespace if it is one you declared confidential |
| GPW-323 | an RDMA device, a secondary network, or both |
| GPW-130 | nothing else |
| GPW-116 to GPW-119 | the name of the setting, not its value. There is one per config file and setting |
| GPW-115 | the name of the setting, and whether a `limit container` setting is absent, open to users or of unknown reach |
| GPW-056, GPW-113 | the component and its version, and the namespace for a finding about one tenant's server or a scheduler outside the platform namespaces. The vGPU Manager of the host below a vGPU machine is a component of its own |
| GPW-104 | the value of `SelectTypeParameters` |
| GPW-105 | nothing else |
| GPW-201 (shared partition) | the partition number and the tenants in it |
| GPW-201 (default partition) | the port and its tenant, or that every port is a full member |
| GPW-202 | the setting and its value, also when the value is the default |
| GPW-073, GPW-074 | the client, as the export list writes it. For networks that are wide only together, all of them. A path too long to show is added |
| GPW-075 | the clients. A new client gives a new fingerprint |
| GPW-076 | the exports that accept `sec=sys`, one finding per server. A new export gives a new fingerprint. A new client of a listed export does not |
| GPW-077 | the inner export and the clients that get more. The finding is on the outer one |
| GPW-083 | with nodemaps off, the exempt NIDs, or only that root squash is off. With nodemaps on, the NID ranges of the nodemap and how root gets through |
| GPW-084 | with nodemaps off, nothing else. With nodemaps on, the NID ranges of the nodemap and which IDs are trusted |
| GPW-085 | which host columns are privileged, and separated host mode |
| GPW-086 | nothing else |
| GPW-087 | which restricted host columns have RShim |

A tenant that joins a shared node or config gets a finding of its own, so it is
not hidden by the ones you accepted. The number of replicas is not in the
fingerprint: if you accept a GPU shared by 2 and it is later shared by 20, the
finding stays accepted.

For GPW-053, authentication counts as turned off on purpose when `authOptions` or
`RAY_AUTH_MODE` says so, in the RayCluster or in its running pods. If only the pods
say it, a scan that doesn't see them gives the finding its other fingerprint.

GPW-056 and GPW-308 are about the cluster, not about the object they are reported
on, so the five values about the object are empty strings for them. The same goes
for GPW-320 when it is about kube-apiserver pods. For GPW-056, if you accept a vulnerable
version, you also accept flaws in that version that are published later, and
other nodes or components of the cluster that run the same version later. Put an
end date on such an exception.

The fingerprint doesn't know which cluster it came from. The same problem in two
clusters has the same fingerprint, so if you scan more than one, store the
cluster next to it.

Messages about roles and SCCs list who holds the grant. A new name in the list
gives a new fingerprint on purpose.

If the same object is in the input twice, its findings have the same
fingerprint. So do two entries for one resource in one sharing config. Count
them as one.

The fingerprint is not encrypted data. Someone who can guess the names can
check the guess, so protect it like the finding.

Before you mark a stored finding as fixed, check that the new scan was complete
and that its rule ran: `applied` is true for it in `catalogue.rules`, or its
status is `RuleRan` in the library.

## Rule ids

An id such as `GPW-001` always means the same check. It is never given to
another one. `pkg/rules/testdata/rule-ids.txt` lists every id ever used, and a
test fails when one is reused or disappears.

A rule is retired like this:

1. The release notes name the rule, the reason and the rule that replaces it, if
   there is one.
2. It leaves the catalogue. Reports no longer list it, and
   `Options.Rules` refuses its id, so a filter doesn't quietly match nothing.
3. Its line in `rule-ids.txt` is marked `retired` and stays there.

A rule that starts to check something else gets a new id, and the old one is
retired. If you load your own catalogue with `--rules`, use your own prefix.

## What we promise

From 0.1.0 on, `pkg/scan` follows semantic versioning. In a `0.x` version, a
breaking change comes with a new minor version and a note in the release.

The JSON form of `scan.Result` uses the names of the report where both hold the
same thing, and is covered by the same promise.

`pkg/scan` can get new struct fields, constants and functions. Name the fields
when you write its structs, and have a default case for `RuleStatus` and
`GapReason`.

Every other package in this module (`pkg/rules`, `pkg/collect`, `pkg/model`,
`pkg/report` and the rest) serves the command. You can import them, but they can
change in any release.

The library doesn't cover live scans, Slurm, your own rule catalogue, or the
JSON and HTML reports. Use the command for those.
