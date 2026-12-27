# First run in the lab

GPUWarden targets both Kubernetes and OpenShift. Every command below is
written with `kubectl`; on OpenShift use `oc` with the same arguments. The
scanner and the probe script try `oc` first and then `kubectl`, and use the
first one that can reach the cluster (`oc` also works against plain
Kubernetes). Override with `--cli` or `CLI=`.

What has and has not been tested:

- The scanner, its rules and the fixture tests were built and run
  (`go test ./...`, scans of `test/fixtures`).
- `gpuwarden scan --live` and the lab manifests have run against a real k3s
  cluster (with `kubectl`) and against OKD 4.20 clusters (with `oc`).
  `gpuwarden verify` B2, B3 and B4 passed on k3s and on OKD 4.20. B1 (GPU
  memory) passed on an NVIDIA RTX A6000 in docker host mode, so on a GPU
  host and not inside a cluster, and in a cluster on an A100 80 GB
  ([GPU-LAB.md](GPU-LAB.md)). B5 was inconclusive on k3s without a GPU, and on
  the A100 node a pod with `runtimeClassName: nvidia` and no GPU request got
  the GPU with the default NVIDIA runtime setting (B5 LEAK), and B5 passed with
  the setting turned off. Expect small differences on a cluster you have not tried, and
  write down what you changed.
- On Slurm, the scan and the hooks have run in a container lab without GPUs
  ([what ran](GUIDE.md#what-has-run-on-a-real-slurm)). The scan and `correlate`
  have also run on two rented nodes with an A100 each
  ([results](CORRELATE.md#what-ran-on-a-slurm-lab-with-gpus)). The GPU lab of
  section 8 has not been built.
- Nothing has been validated on a production cluster.

## 1. Build

```
make build        # produces bin/gpuwarden
make test
```

Go 1.24.7 or newer. Nothing else is needed.

## 2. Offline check (no cluster)

```
bin/gpuwarden scan --dir test/fixtures/bad     # findings at every severity, exit code 1
bin/gpuwarden scan --dir test/fixtures/good    # no findings, exit code 0
```

## 3. Scan the lab cluster (read only)

Log in as a user who can list pods, namespaces, network policies, resource
quotas, serviceaccounts, roles, rolebindings, clusterroles and
clusterrolebindings in all namespaces. For the admission, GPU and node rules
(GPW-030 to GPW-041, GPW-046, GPW-047 and GPW-052) the user also needs to list nodes, runtimeclasses, clusterqueues and localqueues (Kueue, optional), Volcano queues (optional), configmaps in all
namespaces, and validatingwebhookconfigurations and
mutatingwebhookconfigurations. For the shared storage rules (GPW-068 and
GPW-069) the user needs to list persistentvolumes and csidrivers; without
them those rules are listed as not collected and the scan exits 3. On OpenShift the user also needs to list
SecurityContextConstraints; on Kubernetes that kind is skipped silently. The
NVIDIA ClusterPolicy kind is optional the same way: a cluster without the GPU
operator is not an error, and neither is KubeVirt's own object
(`kubevirts` in `kubevirt.io`, GPW-082). So are the DRA kinds (`deviceclasses`,
`resourceslices`, `resourceclaims` and `resourceclaimtemplates` in
`resource.k8s.io`). ConfigMaps are listed in every namespace, because the GPU
operator namespace can have any name. The scanner keeps only the ones that
look like a GPU config (sharing or MIG) or the settings of a driver a rule
reads (Multus, dcgm-exporter, Cilium, Storage Scale CSI) and drops the rest in
memory, but the
login needs that read access, and that is wider than the scan strictly needs.
If the login cannot list ConfigMaps everywhere, GPW-035 to GPW-037 are listed as not collected and the scan exits 3. The
scanner only runs `get`, one resource kind at a time, and checks first that
the CLI can reach the cluster. It also reads Deployments, StatefulSets,
DaemonSets, Jobs and CronJobs (and DeploymentConfigs on OpenShift), plus
ReplicaSets and ReplicationControllers to match pods to their owners.

If a kind cannot be read, the scanner warns on stderr and carries on, and
skips only the rules that need that kind: GPW-010, GPW-043 and GPW-044 need NetworkPolicy (and the Cilium policy kinds, when the cluster has that API),
GPW-011 needs ResourceQuota, GPW-045 needs ResourceQuota and pods, the binding and SCC rules need the RBAC kinds and
SCCs, GPW-030, GPW-032 and GPW-033 need validating webhooks, GPW-031 and GPW-041 mutating ones,
GPW-034 and GPW-040 run on whichever webhook kind they can read (and exit 3 if one
is missing), GPW-039 needs validating webhooks and Namespaces, GPW-035
to GPW-037 need ConfigMaps, DaemonSets, ClusterPolicy and pods in every
namespace, and GPW-038 needs Nodes and pods in every namespace. With
`--namespace` those pods and DaemonSets are read cluster-wide too; if that is
forbidden the four rules are listed as not collected. GPW-017 is the exception: without ServiceAccounts it still judges each
pod on its own field (an explicit `false` is safe, an explicit `true` or an
unset field is a finding that says the ServiceAccount could not be read), and
the report lists it as not-collected so the scan still exits 3. The report lists each skipped rule with its reason, instead of claiming
the policy is missing. Only unreadable pods stop the scan.

Skipped rules come in two kinds. A rule that names the other platform (an
OpenShift SCC rule on plain Kubernetes) is "not applicable", printed as one
informational line, and does not change the exit code. A rule that could not
read its input is "not collected": the scan is incomplete and exits 3 (not 0)
unless you pass `--allow-skipped`.

The platform is decided once and used for both things: which rules apply, and
whether `openshift-*` counts as a system namespace. `--platform
kubernetes|openshift|auto` sets it (`--openshift` is an alias for `--platform
openshift`). With `auto` a live scan asks the cluster whether it serves the
`security.openshift.io` API. A `--dir` scan stays unknown and runs every rule,
even when the manifests hold SCCs, because anyone who can add a file can add an
SCC. Labels and annotations are never used.

Two rules read more than the object in front of them:

- GPW-017 (token mounted) follows what the kubelet does: the pod's
  `automountServiceAccountToken` wins, then its ServiceAccount's, and with
  neither set the token is mounted.
- GPW-012 (can run as root) in a live scan of OpenShift: a workload template that pins no
  user is not reported when no SCC its ServiceAccount may use admits an
  arbitrary UID. "May use" is read from SCC `users` and `groups` (including
  `system:serviceaccounts`, `system:serviceaccounts:<ns>` and
  `system:authenticated`) and from RoleBindings and ClusterRoleBindings that
  grant `use` or bind `system:openshift:scc:<name>`. An SCC with RunAsAny, a
  MustRunAs UID of 0 or a range that starts at 0 keeps the finding. So do
  missing SCC or RBAC data, a binding to a role the scan could not read, no
  usable SCC at all, Kubernetes, and an unknown platform. Live pods are never
  used as proof, because a tenant can create a pod that names any owner, and
  neither is the `openshift.io/scc` annotation.

A live scan skips system namespaces and prints their names and how many
resources that left out. Which namespaces count depends on the cluster:

- `kube-system`, `kube-public` and `kube-node-lease` are always system.
- `openshift` and `openshift-*` are system only on OpenShift. `--live` detects
  that from the `security.openshift.io` API (not from which CLI you used), or
  you pass `--platform openshift`. On plain Kubernetes they are ordinary namespaces.
- The GPU operator namespace is system when a collected ClusterPolicy reports
  it in `status.namespace`, when you name it with `--system-namespaces`, or
  when it is `gpu-operator` or `nvidia-gpu-operator`
  and holds the operator: a DaemonSet or Deployment labelled
  `app.kubernetes.io/part-of=gpu-operator`, or the NVIDIA device plugin.
  Otherwise it is scanned. The last proof cannot be checked against the API,
  so anyone who can create such a DaemonSet in a namespace of that name can
  get it skipped; check the skipped list in the summary. An ownerReference to
  a ClusterPolicy proves nothing, because tenants write the ownerReferences of
  their own objects.
- `default` is not a system namespace. It gets every rule.

`--include-system` scans all of them. A namespace you name with `--namespace`
is always scanned, system or not.

A `--dir` scan skips none of these, because files prove nothing about the
cluster. To scan a saved dump without the platform's own workloads, name their
namespaces, and the platform if it is OpenShift:

```
bin/gpuwarden scan --dir dump \
  --system-namespaces kube-system,kube-public,kube-node-lease,gpu-operator
bin/gpuwarden scan --dir dump --platform openshift \
  --system-namespaces "kube-system,kube-public,kube-node-lease,openshift,openshift-*,nvidia-gpu-operator"
```

Do this only for a dump you took yourself. For manifests from a pull request
leave the flag out. The result says `NOT CHECKED` and lists what was left out.

A live scan does not collect Succeeded and Failed pods, so they are not evaluated. They
no longer run, but a finished pod from a privileged Job will not show up in
the report either.

Every pod is checked on its own spec. To avoid one finding per replica, a
finding on a pod, ReplicaSet or Job is merged into the finding on an owner only
when the two have the same rule and message and the owner chain up to it (Pod,
ReplicaSet or Job, then Deployment or CronJob) is verified. Every link must be a
`controller: true` ownerReference whose uid, kind, name and namespace match a
collected object. The chain ends at the first link that does not: what is below
it can still merge, and what owns the workload does not matter. A pod that
differs from the owner's template only in scheduling or in cpu and memory is
merged and named on the owner's finding. A pod with any other difference, a
mesh sidecar included, keeps all its findings (see [the guide](GUIDE.md) for the
whole rule). Pods with ephemeral containers are never merged, and a confirmed
finding is not merged into an unconfirmed one.

Exit codes: 0 clean, 1 a finding at or above `--fail-on`, 2 the scan could not
run, 3 no failing finding but some rules were skipped.

The first live scan is also your first measurement for the "scan under
2 minutes" target: note the time and the cluster size.

## 4. Create the two tenants (E2)

```
kubectl apply -f lab/e2-tenants.yaml
bin/gpuwarden scan --live --namespace tenant-a
bin/gpuwarden scan --live --namespace tenant-b
```

Both scans should come back clean. The ResourceQuota uses
`requests.nvidia.com/gpu`; it is accepted on clusters without GPUs too.

## 5. Positive control for the scanner (E4)

The file holds the namespace and the pods. Apply the namespace first, grant
the privileged SCC if you are on OpenShift, then apply the pods.

Kubernetes:

```
kubectl apply -f lab/e4-broken.yaml
```

The namespace carries Pod Security Admission labels set to `privileged`, so
this is all it takes.

OpenShift (use `oc`, or `kubectl` if that is what you are logged in with; the
commands are the same). Create the namespace first, grant the SCC, then apply
the file. Applying the file re-applies the namespace, which is harmless:

```
oc create namespace gpuwarden-e4
oc create rolebinding gpuwarden-e4-scc-privileged \
  --clusterrole=system:openshift:scc:privileged \
  --serviceaccount=gpuwarden-e4:default -n gpuwarden-e4
oc apply -f lab/e4-broken.yaml
```

Run it twice and the first two commands fail with "already exists"; that is
fine.

Pods can't be changed in place. If `lab/e4-broken.yaml` changed since the
namespace was last applied, `apply` fails on the old pods with "pod updates may
not change fields" and the scan shows the old specs, so rules can go missing.
In that case delete the lab namespace first (`kubectl delete namespace
gpuwarden-e4`, only this namespace) and start this step again.

Before scanning, check the lab is really up. You should see 8 pods Running:

```
kubectl get pods -n gpuwarden-e4 --no-headers | grep -c Running     # expect 8
```

If you get fewer, the scan below will miss rules and that is not a scanner
bug. Look at `kubectl get events -n gpuwarden-e4` first.

Then scan. The lab namespace is not a system namespace, so no extra flag is
needed:

```
bin/gpuwarden scan --live --namespace gpuwarden-e4
```

Which rules the control is expected to show:

| Platform | Expected in the scan |
| --- | --- |
| Kubernetes | GPW-001 to GPW-014, GPW-016 to GPW-018, GPW-020, GPW-023 |
| OpenShift | the same, plus GPW-025, GPW-027 and GPW-029 |

The scan can show more than this list. Webhook rules (GPW-030 to GPW-041)
look at cluster-wide configurations, and a webhook that covers every
namespace is reported in a `--namespace gpuwarden-e4` scan too. On the lab
clusters on 2026-12-08 that was GPW-030 and GPW-032 on k3s (the kyverno TTL
webhook) and GPW-041 on OKD (the Istio sidecar injector). Those are real
findings about the cluster, not about E4, so the check is "nothing on the list
is missing", not "nothing else appears".

On OpenShift the extra three come from one thing: the lab rolebinding grants
the built-in `privileged` SCC to `gpuwarden-e4:default`. GPW-029 is the
rolebinding itself. GPW-025 and GPW-027 are reported on the cluster's own
`privileged` SCC, which allows host access and any UID, because a tenant
service account can now use it. The lab creates no SCC. Those two findings
name only `gpuwarden-e4` grantees (plus any broad group the SCC lists); a scan
with `--namespace gpuwarden-e4` shows them, and other tenants' service accounts
never appear in them.

Rules the lab cannot show, because they need something the lab does not
create, are covered by the fixtures in `test/fixtures/bad` only:

- GPW-015 (procMount Unmasked): the API server drops or rejects the field
  unless an alpha or beta feature is on.
- GPW-019 (GPU requested without a limit): the API server refuses such a pod.
- GPW-021 (admin role bound to everyone): the lab runs privileged pods, so a
  binding that gives every authenticated user `edit` here would let anyone on
  a shared cluster create a privileged pod. The control must not open a hole
  wider than its own pods.
- GPW-022 and GPW-024 (no PSA label, baseline only): the namespace already
  enforces `privileged`, which is GPW-023.
- GPW-026 and GPW-028 (an SCC granted to a broad group, a built-in SCC that
  was loosened): they need an SCC the lab would have to create or edit, and
  SCCs are cluster scoped. The lab creates nothing outside `gpuwarden-e4`.
- GPW-042 (binding to a tenant service account): ClusterRoleBindings are cluster
  scoped, and RoleBindings in other namespaces would need namespaces outside
  `gpuwarden-e4`; the lab creates nothing outside it. It is covered by
  `test/fixtures/bad`.
- GPW-022 does not apply on OpenShift at all.
- GPW-030 to GPW-034, GPW-039 to GPW-041 (admission webhooks): webhook configurations are
  cluster scoped, and the lab creates nothing outside `gpuwarden-e4`. The
  control cannot show them. They are covered by `test/fixtures/bad`.
- GPW-035 to GPW-037 (GPU sharing config): they need the device plugin config
  in the GPU operator namespace and two tenants that use GPUs. The lab has no
  GPU yet and does not touch operator namespaces.
- GPW-048 and GPW-049 (GPU Feature Discovery and MIG labels on nodes), GPW-050
  and GPW-051 (DRA quota and adminAccess): they need GPU nodes with the
  operator labels and a cluster with DRA enabled. Label names, API versions
  and quota keys are constants to confirm on the Nebius lab cluster.
- GPW-038 (GPU node shared by tenants): it needs a node that advertises GPUs,
  and `gpuwarden-e4` is one namespace, so it never sees two tenants on a node.

A scan of a whole lab cluster (not just `gpuwarden-e4`) can still report
GPW-031 on platform webhooks that fail open, which OKD ships, and GPW-034 for
a policy engine or cert-manager that runs in a namespace the scanner does not
know as a platform one. Those are real settings of the cluster, not a lab
bug; decide whether tenants can write to those namespaces. GPW-035 to GPW-038
read pods from every namespace, also with `--namespace`; the report keeps only
the findings that name the requested namespace.

A rule from the first row that does not appear is a bug in the rule or in the
live collector: open an issue.

Platform notes:

- Kubernetes: if a policy engine (Kyverno, Gatekeeper) rejects the pods, that
  is the engine doing its job; exempt `gpuwarden-e4` in the lab.
- OpenShift: without the SCC grant, a regular user's pods are rejected at
  admission. A cluster-admin bypasses SCC checks when creating pods, so the
  pods may start even without the grant. Either way, the "8 pods Running"
  check above is the one to trust. The scanner reports only the namespace
  rules when no pods exist.

## 6. Isolation experiments (`gpuwarden verify`)

`gpuwarden verify` runs each probe twice: a broken setup in `gpuwarden-e4` (the
positive control, must say FOUND) and the isolated setup in `tenant-a` and
`tenant-b` (must say NOT_FOUND). It needs the tenants from step 4. Details,
what each probe proves and what it does not: [VERIFY.md](VERIFY.md).

```
bin/gpuwarden verify b2 --context lab --node <worker>  # shared memory, replaces lab/b2-shm-probe.sh
bin/gpuwarden verify b3 --context lab --node <worker>  # scratch
bin/gpuwarden verify b4 --context lab    # network
bin/gpuwarden verify b1 --context lab    # GPU memory, needs a node with nvidia.com/gpu
bin/gpuwarden verify b1 --docker           # GPU memory on a standalone host with docker
```

Replace `lab` with your kubeconfig context (`--kubeconfig <file>` picks the
file). `verify` refuses to create pods unless you give `--context` or `--yes`.

Exit codes: 0 all pass, 1 a leak in isolated mode, 2 usage or cluster error,
4 inconclusive (a positive control did not leak, or a run failed).

The CLI is `oc` or `kubectl`, whichever reaches the cluster first (`--cli`
overrides). On OpenShift it grants the privileged SCC to `gpuwarden-e4` with a
rolebinding itself; on Kubernetes it only sets the Pod Security labels. It
creates pods only in `tenant-a`, `tenant-b` and `gpuwarden-e4`, labelled
`app.kubernetes.io/managed-by=gpuwarden-verify`, and deletes only those. If a
pod does not finish, the report shows the `describe` events and the logs.
`--keep` leaves the pods for inspection. Run each probe once per platform you
have and record the result.

`lab/b2-shm-probe.sh` still works and does the same as `verify b2`; `verify`
replaces it and the script will go once the Go probe has run on every lab
platform.

## 7. Clean up

```
kubectl delete namespace gpuwarden-e4
kubectl delete -f lab/e2-tenants.yaml      # only if you want the tenants gone
```

## 8. Slurm lab with GPUs (not built yet)

There is no Slurm cluster with GPU nodes in the lab yet; a Nebius lab
(Soperator) is prepared and has not been run. The saved output in
`test/fixtures/slurm/` was written by hand to look like real `scontrol` output.
Until a cluster exists:

```
bin/gpuwarden scan --slurm-dir test/fixtures/slurm/bad    # exit 1, one finding per Slurm rule
bin/gpuwarden scan --slurm-dir test/fixtures/slurm/good   # exit 0
```

What a Slurm lab needs: one controller and two or more GPU nodes (a single
node with several GPUs is enough for a first check), `slurmdbd` for accounting
enforcement, cgroup v2 on the nodes, and two Unix users that act as tenants.
When it exists:

1. Run `scontrol show config`, `scontrol show partition -a -o` and
   `scontrol show node -a -o` on the controller, save them with the file names in
   the README, and copy `cgroup.conf` and `gres.conf` next to them. Keep the
   real output out of git if it holds real host names.
2. Run `gpuwarden scan --slurm` on the controller as a normal user. Compare it
   with the saved copy.
3. Positive control for GPW-100: with `ConstrainDevices=no`, a job from one user
   asking for one GPU can see all of them in `nvidia-smi`. With `yes` it sees
   one. Record both before trusting the rule.

## 9. Write it down

Keep a short record of each experiment. Note the platform and version, what
you changed, and what you expected to see.
