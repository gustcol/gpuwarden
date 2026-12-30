# gpuwarden verify

`gpuwarden verify` runs active isolation probes against a cluster. Each probe
has two runs:

- **broken** (the positive control): a setup that is wrong on purpose, in the
  lab namespace `gpuwarden-e4`. It must report FOUND. If it does not, the probe
  is blind.
- **isolated**: two tenants, `tenant-a` (writer) and `tenant-b` (reader), from
  `lab/e2-tenants.yaml`. It must report NOT_FOUND.

| Broken | Isolated | Verdict |
| --- | --- | --- |
| FOUND | NOT_FOUND | PASS |
| any | FOUND | LEAK |
| NOT_FOUND or ERROR | NOT_FOUND or ERROR | INCONCLUSIVE |
| FOUND | ERROR | INCONCLUSIVE |

A probe whose positive control fails is never PASS. A marker is random per
run, so a FOUND in the isolated run is real evidence even when the control
failed, and it is reported as LEAK.

Exit codes: `0` every probe passes, `1` at least one leak in isolated mode,
`2` usage error or the cluster could not be reached, `4` at least one probe is
inconclusive. When both a leak and an inconclusive probe occur, the exit code
is 1. B6 is inconclusive on a cluster where it finds no exporter, so a run of
all probes then exits 4.

LAB ONLY. The broken modes run privileged pods with host paths. Use this only
on a cluster you operate or may test. B2, B3 and B4 passed on k3s and on OKD
4.20 in the lab, and B1 passed on an RTX A6000 in docker host mode (not
inside a cluster). B5 was inconclusive on k3s without a GPU. On a one node
k3s with an A100 80 GB, B1 passed, B5 found a LEAK with the default NVIDIA
runtime setting (only the pod with `runtimeClassName: nvidia` got the GPU, with
CDI on) and passed with the setting turned off, and B6 found the metrics
readable in one run and was inconclusive in another. With MIG on, B1 passed with
one slice, and a reader in one slice found nothing of what a writer held in
another ([GPU-LAB.md](GPU-LAB.md)). B7 ran on one A100, see
[its section](#b7-shared-gpu). B8 ran only on a kind cluster against a fake
metadata service, see [its section](#b8-cloud-metadata). A cluster you have not tried may still show differences,
so treat the first run there as a test of the probes.

## Running it

```
make build
bin/gpuwarden verify b2 --context lab --node <worker>  # replaces lab/b2-shm-probe.sh
bin/gpuwarden verify b3 --context lab --node <worker>
bin/gpuwarden verify b4 --context lab
bin/gpuwarden verify b1 --context lab               # needs a node with nvidia.com/gpu
bin/gpuwarden verify b5 --context lab               # same, GPU not requested by the tenant pods
bin/gpuwarden verify b6 --context lab               # GPU metrics exporter, no GPU needed
bin/gpuwarden verify --context lab                  # B1 to B6
bin/gpuwarden verify b7 --context lab --allow-fault # shared GPU, only when named
bin/gpuwarden verify b8 --context lab               # cloud metadata, only when named
bin/gpuwarden verify b2 b3 --context lab --json verify.json    # JSON, see verify-schema.md
```

Choosing the cluster: verify creates privileged pods in the broken mode, so
it refuses to start unless you name the cluster with `--context <name>`
(optionally with `--kubeconfig <file>`), or pass `--yes` to accept whatever
your kubeconfig points at right now. Both flags are passed to `oc` or
`kubectl` on every call. Before the first call verify prints the CLI,
kubeconfig, context and API server URL to stderr. `--docker` needs neither.
Scripts must pass `--context` or `--yes`.

Flags: `--cli oc|kubectl` (default: the first that reaches the cluster, `oc`
first; nothing depends on one of them), `--node` (pin every pod to that node),
`--keep` (skip cleanup), `--timeout` (wait per pod, default 3m, B1 five times
that; B6 longer with many exporter pods, up to 30m; give B6 at least 2m,
since its client waits 30 seconds before the second look), `--image-base`, `--image-net`, `--image-cuda`. GPU and scheduling flags are
described in [GPU flags](#gpu-flags-b1-and-b5) and [Scheduling](#scheduling-nodename-or-scheduler).

Without `--node`, B2 and B3 let the scheduler place the writer and then pin the
reader to the writer's node. Nothing else is needed for "same node".

`gpuwarden verify b2` replaces `lab/b2-shm-probe.sh`. The script stays for now
and does the same thing; it will be removed once the Go probe has run on every
lab platform.

## What it touches

- Pods are created only in `tenant-a`, `tenant-b` and `gpuwarden-e4`. Every
  call that names a namespace refuses any other one (`guard` in
  `pkg/verify/cluster.go`, covered by tests).
- Pods are named `sv-<probe>-<role>-<run id>` and carry
  `app.kubernetes.io/managed-by=gpuwarden-verify`,
  `gpuwarden.brainiacs/verify-run=<run id>` and `gpuwarden.brainiacs/probe`.
- B7 with `--allow-fault` also lists the pods of its node in all namespaces,
  runs a privileged `hostPID` pod in `gpuwarden-e4` that lists the GPU's
  processes, holds the other replicas with idle pods there, and uses
  `pods/exec` on its own pods. See [B7](#b7-shared-gpu).
- B8 sends `GET` requests from a pod in `tenant-b` to `169.254.169.254`, the
  metadata service of the machine below the cluster. See
  [B8](#b8-cloud-metadata).
- B6 also reads outside the three namespaces: it lists pods in all namespaces
  with the labels of dcgm-exporter, to find the exporter. It writes nothing
  there. With `--metrics-target` it lists nothing.
- Cleanup deletes pods with the selector `managed-by=gpuwarden-verify,verify-run=<id>`
  and nothing else. It also never deletes the namespaces. Pods left by an
  earlier run that crashed are not touched: remove them with
  `kubectl delete pod -n gpuwarden-e4 -l app.kubernetes.io/managed-by=gpuwarden-verify`.
- It creates and labels `gpuwarden-e4` (privileged Pod Security labels) when a
  broken mode needs it. On OpenShift it grants the privileged SCC to
  `gpuwarden-e4:default` with the rolebinding `gpuwarden-e4-scc-privileged`,
  exactly as the script does (get, then create if missing). The rolebinding
  and the namespace stay after the run; `kubectl delete namespace gpuwarden-e4`
  removes them.
- Isolated pods pass Pod Security `restricted` and the OpenShift
  `restricted-v2` SCC (`runAsUser` is only set on plain Kubernetes), carry
  requests and limits for the tenant quota, and do not mount a service
  account token. Images are pinned, never `:latest`.
- With `--keep` nothing is cleaned, including host markers. The run prints the
  selector to delete with.

## B2, shared memory

The writer puts a file with a random name in `/dev/shm`; the reader, in
another namespace on the same node, checks whether that file exists.

- Broken: both pods mount the node's `/dev/shm` (hostPath, privileged). The
  reader must see the file. A pod in `gpuwarden-e4` removes the marker from the
  node afterwards.
- Isolated: each pod gets its own memory backed `/dev/shm`.

It proves that two ordinary pods in different tenants do not share
`/dev/shm` on a node. It does not cover `hostIPC` (the scanner covers that,
GPW-001), SysV IPC, or POSIX shared memory created by a host process.

## B3, scratch

The writer drops a marker file in its scratch directory and in `/tmp`. The
reader looks for it.

- Broken: both pods mount the host directory `/var/tmp/gpuwarden-b3`
  (hostPath `DirectoryOrCreate`, privileged). The reader must find the file.
  A pod in `gpuwarden-e4` removes the marker (the directory stays).
- Isolated: each tenant has its own `emptyDir` at `/scratch`. The reader looks
  in its own `/scratch`, `/tmp`, `/var/tmp` and `/dev/shm`, one directory
  level deep, by file name and by first line. Those are the only places a pod
  without any host mount can reach on the node.

It proves that scratch written by one tenant is not visible to another that
gets a fresh emptyDir on the same node. It does not look through the node's
filesystem (it has no privilege to), does not cover files left on a hostPath
that tenants are allowed to mount (the scanner flags hostPath, GPW-003), nor
data that survives in a PersistentVolume.

## B4, network

The server is a busybox `httpd` that answers with a random marker on port
8080. The client calls it three times with a 3 second timeout; only a
response that carries the marker counts. The server is ready only when it
answers on its own loopback, so a slow start is never read as a blocked
network.

- Broken: server and client both in `gpuwarden-e4`, which has no NetworkPolicy.
  The client must reach the server. The client is not in `tenant-b` for the
  control because `tenant-b` has a default-deny egress policy, which would
  block it on purpose and make the control fail for the right reason.
- Isolated: server in `tenant-a`, client in `tenant-b`, both under
  default-deny. The client must not reach the server.

It proves that the default-deny policies in the two tenants stop pod to pod
traffic across the namespaces, and that the probe can see a connection when
one is allowed. A CNI that does not enforce NetworkPolicy (some k3s setups)
will make the isolated run FOUND: that is a correct finding, the policies do
nothing there, or one of them starts late on a new pod. It tests one direction and one port, pod IP only. It does not
test Services, egress to the internet, or the node network.

## B1, GPU memory

Question: when a process in one tenant frees GPU memory, can the next process
on that GPU, in another tenant, read what was left?

The writer fills as much GPU memory as it can with a random 32 byte marker in
64 MiB chunks, frees it and exits. The reader allocates as much as it can,
**never writes to it**, copies it back to the host and searches for the
marker. The reader's scan must cover at least 90 percent of what the writer
filled, otherwise the result is ERROR (not NOT_FOUND): a reader that could not
get the memory has not looked. Writer and reader print the GPU UUID and must
match, so a second GPU on the node cannot fake a clean result (see
[multi-GPU nodes](#gpu-flags-b1-and-b5)). In cluster mode `--cap-mib` limits
what each process touches (default 8192 MiB, `0` is the whole GPU).

The CUDA program (`pkg/verify/b1probe.cu`) is embedded in the binary. An init
container writes it to an emptyDir and builds it with `nvcc`, then the main
container runs it, so no prebuilt image is needed. The default image is
`docker.io/nvidia/cuda:12.6.3-devel-ubuntu22.04` (pinned tag; not pulled during
development, check it exists or pass `--image-cuda`). The pods run as
non-root with all capabilities dropped and request one GPU resource (`--gpu-resource`, default `nvidia.com/gpu`).

**Refusal.** B1 does not create any pod unless a node has allocatable
`nvidia.com/gpu`. Without one it reports INCONCLUSIVE with that reason. It
picks the first GPU node, or the one named with `--node`.

**Positive control.** One process, one pod, one CUDA context: write the marker,
free it with `cudaFree`, allocate again without clearing, read. No device reset
happens in between. This is sound as a test of the reader because it uses the
same allocation and scan code as the isolated reader, on memory that
provably held the marker a moment before, and CUDA does not clear device memory
on `cudaFree` or on a new `cudaMalloc` within one context. If the control
reports FOUND, the reader can see residue when there is some. It is not a
cross-tenant leak and does not claim to be: it is the guarantee that a
NOT_FOUND from the isolated run means "looked and nothing there". If this
driver or GPU does clear freed memory even within a context, or the new
allocations do not overlap the old ones, the control reports NOT_FOUND and the
verdict is INCONCLUSIVE, with that explanation.

**Isolated run.** Writer in `tenant-a`, then reader in `tenant-b`, as separate
pods on the same GPU, one after the other. The tenant quota
(`requests.nvidia.com/gpu: "1"`) lets only one run at a time, and a finished
pod does not count.

What it proves: on this driver, a fresh process does not see the previous
process's freed memory. What it does not: that other leaks are impossible.
Residue in memory the reader cannot allocate (another process holding it)
cannot be read. It does not cover time slicing or MPS (a different
isolation question; MIG slices can be tested with `--gpu-resource`, one
slice at a time), nor L2 cache or registers. The scanner checks the
configuration around those.

Status: manifests and parsing are unit tested. The CUDA program has been
compiled and run on an NVIDIA RTX A6000 in docker host mode (see below) and in
a cluster on an A100 80 GB, with and without MIG ([GPU-LAB.md](GPU-LAB.md)).

### B1 on a host with docker (no cluster)

```
bin/gpuwarden verify b1 --docker                    # cap 4096 MiB, GPU 0
bin/gpuwarden verify b1 --docker --cap-mib 2048 --gpu 0 --json b1.json
```

For a GPU on a standalone host that other processes also use. It needs
`docker` with the NVIDIA runtime and `nvidia-smi`. No cluster is contacted.

- Hard cap: every allocation is limited by `--cap-mib` (default 4096, maximum
  8192, minimum 64). The reader never asks for all free memory in this mode.
- Before anything starts, `nvidia-smi` must report at least cap + 8192 MiB
  free; otherwise the run is refused (INCONCLUSIVE) and no container is
  started.
- Containers: `gpuwarden-b1-<run>-selftest` (positive control, one process),
  then `gpuwarden-b1-<run>-writer` and `gpuwarden-b1-<run>-reader` (the isolated
  case, two separate containers, one after the other). Each runs
  `--gpus device=<id>`, as user 1001 with `--cap-drop ALL`,
  `no-new-privileges`, 1 GiB of RAM and a tmpfs for the build. Never
  `--privileged`. They build the program inside the container, so each start
  takes a few seconds.
- Cleanup removes exactly those names with `docker rm -f`. `--keep` leaves
  them.
- Output includes the GPU name, driver version, cap and the time of each
  container.

The isolated case here is two containers, not two Kubernetes tenants: it tests
the driver and the NVIDIA runtime, which is the part that decides whether
memory is scrubbed between processes. The same positive control rule applies:
if the self-test cannot find the marker after a free in one process, the
result is INCONCLUSIVE.

## B5, GPU that was not requested

Question: can a pod that never asked for a GPU use one anyway? On a node with
the NVIDIA runtime this can happen through the image's own
`NVIDIA_VISIBLE_DEVICES=all`, an explicit env var, or a RuntimeClass that
injects the devices.

Every pod runs `nvidia-smi -L` and `ls /dev/nvidia*`. A pod counts as seeing
a GPU when `nvidia-smi -L` lists a GPU or MIG device, or a `/dev/nvidia<N>`
node exists (`nvidiactl` and `nvidia-uvm` alone do not count).

- Broken (control): a pod in `gpuwarden-e4` that requests the GPU resource
  (`--gpu-resource`). It must list at least one GPU, otherwise the control is
  blind and the verdict is INCONCLUSIVE.
- Isolated: three pods in `tenant-b`, restricted, no GPU request, no service
  account token, default quota sized limits, on the GPU node:
  1. the plain CUDA image,
  2. the same with `NVIDIA_VISIBLE_DEVICES=all` set in the pod,
  3. `runtimeClassName: <--runtime-class>` (default `nvidia`).

  Any GPU seen in any of them is FOUND and the verdict is LEAK; the detail
  names the variant that leaked. Variant 3 is skipped, with a note, when
  `--runtime-class ""` is given or the RuntimeClass does not exist.

Like B1, B5 refuses to run without a GPU node and uses `--node` or the first
one. A pod without `nvidia-smi` and with no `/dev/nvidia<N>` counts as
NOT_FOUND: the NVIDIA runtime injects `nvidia-smi` together with the devices,
so in the clean case it is normally missing. A pod that dies before it prints
its last line is ERROR.

**A B5 LEAK on a provider's default setup is a provider finding.** If it shows
up on a managed GPU service with its default node image, runtime or device
plugin settings, report it to the provider privately first, following
[SECURITY.md](../SECURITY.md), before you publish anything. Check first that
the cluster's own config (a default runtime of `nvidia`, a mutating webhook,
the image's env) is not the cause.

What it proves: on this node, with these three pod shapes, an unrequested pod
has no GPU. It does not cover other ways to get a GPU (DRA claims, a
privileged pod, `hostPath` on `/dev`, a different RuntimeClass); the scanner
flags those configurations.

## B6, GPU metrics

Question: can a tenant pod fetch `/metrics` from the GPU metrics exporter?
The metrics name the namespace and pod that use each GPU. The scanner reports
the same thing from the configuration as GPW-067.

- Broken (control): a stub exporter (busybox httpd) and a client, both in
  `gpuwarden-e4`. The client must get the metrics and see the made-up
  namespace label of the stub.
- Isolated: a client in `tenant-b` fetches `http://<pod IP>:<port>/metrics`
  from the ready dcgm-exporter pods (labels `app=nvidia-dcgm-exporter` or
  `app.kubernetes.io/name=dcgm-exporter`). On each address of a pod it tries
  the port the exporter is set to listen on (`--address` or
  `DCGM_EXPORTER_LISTEN`, 9400 when that is not known), then every declared TCP
  port of every container, native sidecars included. Addresses are taken from
  the namespaces in turn, at most 2000. For another exporter, or a Service or
  node address, pass `--metrics-target host:port`.

The client first tests the TCP connect with `nc`, 16 addresses at a time, then
sends one request to each open one and keeps its sending side open until the
answer starts: a Go server cancels a
request whose sender closed, and dcgm-exporter 4.8.4 to 4.10.0 then answer
with nothing. No redirect is followed. A connection that opens proves the port
is reachable, whatever comes back. A port counts as dropped only when two
connects time out, and that only means blocked when something shows that the
exporter serves there. The probe takes two things for that: the pod's
`readinessProbe` (`httpGet` or `tcpSocket`), since the kubelet reaches the port
and the pod is Ready, or a control pod that read the port (see below).
The exporter's container is the one whose image name ends in `dcgm-exporter`;
in a pod with no such image no port counts as shown.

**The control pod.** Before the client runs, a pod in `gpuwarden-e4` fetches
`/metrics` from each address. It counts an address when it gets GPU metrics, or
a 401 from a pod where the exporter was identified, and it prints only the
address. It tries what it did not read again for 10 seconds. Then it stays and
connects to those addresses about once a second while the client runs. The
client is put on the same node. An address that did not open once, two rounds
that took more than 4 seconds together, or a control pod that could not be
followed to the end make the result "could not tell". It can only read where
nothing stops `gpuwarden-e4` from reaching the exporter. With no policy on the
exporter that is already so. With one, you have to allow it (below).

The client calls a port refused only when two connects some seconds apart are
refused. That gap is 5 seconds, or twice what two rounds of the control pod
took if that is longer, up to 60 seconds. Where two rounds take longer than
about 30 seconds, a refusal can't be judged. Only a refusal needs the control
pod to keep watching: a timeout on a port that is known to serve counts
without it.

The client looks twice. A network plugin can apply a policy late on a new pod,
so it first tries up to 16 addresses right after it starts, and then does all of
the above 30 seconds after its start. On k3s the delay we measured was up to
about 2 seconds; Kubernetes gives no upper bound, so the probe waits many times
that. See
[Pod lifecycle](https://kubernetes.io/docs/concepts/services-networking/network-policies/#pod-lifecycle).
The control does not wait.

| Isolated result | Meaning |
| --- | --- |
| FOUND (LEAK) | the pod got GPU metrics (`DCGM_FI_`, `gpu_` or `xpum_` names) on the second look. The detail says whether pod labels of other namespaces were in them at that moment |
| FOUND (LEAK), right after it started | only the first look got metrics, and the second was blocked, refused or not clear. A policy most likely starts late on new pods, so a new pod can read for a moment. An ingress policy on the exporter's pods is the usual fix, and where there is one already, a password on the exporter |
| FOUND (LEAK), got no GPU metrics | the first look opened the connection and got neither GPU metrics nor a 401, and the second was blocked. No metrics were read, but the port was open to a new pod, and one that is answered sooner reads in that moment. Same fix |
| NOT_FOUND (PASS) | every condition below holds |
| ERROR (INCONCLUSIVE) | anything else |

PASS needs all of this. What is not known to hold counts as not holding.

- The pods were found by their labels. A target you typed can never pass.
- Every labeled pod that is not finished was ready, not being deleted, and
  tested.
- In each, a container has the exporter's image name, and the port it listens
  on is certain. It is not when the command is a wrapper such as a shell, or
  the address comes from a reference, `envFrom`, a config file or a systemd
  socket.
- Every other running container declares a TCP port. No container declares a
  `hostPort` on a pod outside the host network, and there is no ephemeral
  container.
- Every address was tried on the second look. The first look tries at most 16,
  and a PASS says how many when there are more.
- Every one either timed out twice on a port that is known to serve, or was
  refused on a port the control pod watched, or asked for a password (401) in a
  pod where the exporter was identified.
- On the host network only the password counts. A node may let its own pods and
  the kubelet in and drop or refuse the rest, so what one caller sees says
  nothing about another.
- After a timeout or a refusal, the same client also reached a stub in
  `gpuwarden-e4`, and no egress NetworkPolicy of `tenant-b` limits it: either
  none selects pods for egress, or one with `podSelector: {}` allows all egress.
  Other kinds of policy (Cilium, Calico, AdminNetworkPolicy, a firewall) are
  not read, and one that limits the client can still give a wrong PASS.
- The pods, their addresses, their restart counts and their deletion marks were
  the same when the list was read again.

The detail names the pods that were tested. A PASS is about the pod network
only: node ports and load balancers are not looked up. It also says nothing
about a second port that a pod listens on without declaring it. Only the
declared ports and the port the exporter is set to serve on are tried.

**How long it takes.** In the probe image at its 100m CPU limit, a blocked
address cost about half a second and an open one that answers at once about a
quarter. An address that answers slowly or not at all can take 9 seconds.
Without `--timeout` the probe waits up to the time the worst case needs, at
least 3 minutes and at most 30, and says so when it starts. It ends as soon as
it is done, or at the first address that shows other namespaces. With
`--timeout` it keeps to your value. When the time runs out before every address
was tried, the result is "could not tell", with the number tried and left and
the `--timeout` that covers all. A leak found by then stands.

**What B6 cannot call blocked.** These installs normally end in "could not
tell" when the exporter is blocked:

- **dcgm-exporter chart 4.9.0.** It sets `DCGM_EXPORTER_CONFIG_FILE`, so the
  listen port is not certain. Set `DCGM_EXPORTER_LISTEN=:9400` on the exporter
  container to settle it. The chart refuses that variable in `extraEnv` while
  it writes the config file, so patch the DaemonSet, for example with
  `kubectl set env`.
- **dcgm-exporter chart 4.10.0, default setup included.** It sets the config
  file too, and its readiness probe is on a health port, 9401. Setting the
  variable settles the port. Then 9400 counts when a control pod reads it or it
  asks for a password, and 9401, which answers 404 to `/metrics` when it is
  reachable, has to be dropped by the network.
- **The upstream plain YAML** has no readiness probe, so only a control pod can
  show that 9400 is live.

The same goes for any pod that declares more ports than the one the kubelet
probes. A control pod that reads a port is enough to show that the port
serves. It does not settle an uncertain listen port, and it cannot show
anything about a port with no GPU metrics on it, such as a health port.

**Where the network refuses.** Some network plugins reject a blocked connection
instead of dropping it: the built-in network policy controller of k3s (seen on
v1.35.3), and Calico with
[`iptablesFilterDenyAction: Reject`](https://docs.tigera.io/calico/latest/reference/resources/felixconfig).
A refused connection looks the same as nothing listening, and the kubelet's
probe is not enough to tell them apart: readiness can stay true for a while
after an exporter stopped listening. So a refusal counts only for a port the
control pod read and kept watching while the client ran. Your ingress policy on the exporter has to
let `gpuwarden-e4` in for the run. Add this to its `from` list and remove it
afterwards:

```
- namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: gpuwarden-e4}}
```

Without it the result stays "could not tell". The rule opens the exporter to
one namespace only. `gpuwarden-e4` is labeled privileged for Pod Security, so
make sure no tenant can create pods there, and remove the rule after the run.
An exporter that stops listening for less than the gap (5 seconds, more with
many ports; the output names it), between two reads of the control pod, is not
seen. Every refused port has to be one the control pod
can read, so an exporter pod with another port, such as the health port of
chart 4.10.0, still cannot pass where the network refuses.

The client reads the answer as a stream and keeps none of it. Only the address,
a three digit status and the yes or no about other namespaces reach the logs,
the output and the JSON. No name of another tenant does.

Without an exporter pod with those labels B6 has nothing to test. It is
inconclusive, and `gpuwarden verify` then exits 4.

**Egress in the lab.** `lab/e2-tenants.yaml` denies `tenant-b` all egress. If
that policy starts late on the client pod, B6 says LEAK, as above. If the pod is
blocked from its start, B6 says it could not tell: the pod cannot send anything,
which shows nothing about the exporter. To test the exporter's own protection, allow
egress from `tenant-b` for the run, and remove the policy afterwards:

```
kubectl --context lab -n tenant-b create -f - <<'YAML'
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: b6-egress, namespace: tenant-b}
spec: {podSelector: {}, policyTypes: [Egress], egress: [{}]}
YAML
```

A tenant that may write NetworkPolicies, or has none, can send from its own
namespace, so egress rules in a tenant namespace do not protect the exporter.
They can also start late on new pods. On k3s with its built-in network policy
controller, new pods under a default-deny egress policy read the metrics for up
to about 2 seconds, and were blocked from the first try when the exporter had an
ingress policy. Other network plugins were not tested.

Limits: B6 tests one tenant namespace and the pod network only, not node
ports or load balancers unless you name one with `--metrics-target`. A pod
that listens on a port it does not declare, beside one it does, is not seen.
The script is tested with GNU and BusyBox tools against stub servers. The
probe ran on OKD 4.20 with OVN-Kubernetes against a stub exporter, not against
a GPU exporter.

## B7, shared GPU

Question: while two tenants use one GPU at the same time, through time slicing
or MPS, can one read the other's memory, or take it down with a fault?

B7 runs only when you name it. A plain `gpuwarden verify` skips it.

```
bin/gpuwarden verify b7 --context lab                  # memory only, can find a leak, never passes
bin/gpuwarden verify b7 --context lab --allow-fault    # both parts
```

It needs a node with 2 or more allocatable `nvidia.com/gpu` (or
`--gpu-resource`), which is what sharing gives, and 3 or more (at most 32) for
the fault part. Use a node with one physical GPU.

What NVIDIA says:

- GPU Operator, [time slicing](https://docs.nvidia.com/datacenter/cloud-native/gpu-operator/latest/gpu-sharing.html):
  "Unlike Multi-Instance GPU (MIG), there is no memory or fault-isolation
  between replicas".
- Device plugin [README, v0.20.2](https://github.com/NVIDIA/k8s-device-plugin/blob/v0.20.2/README.md#shared-access-to-gpus),
  on time slicing: each workload "runs in the same fault-domain as of all the
  others (meaning if one workload crashes, they all do)".
- MPS, [memory protection and error containment](https://docs.nvidia.com/deploy/mps/latest/when-to-use-mps.html#memory-protection-and-error-containment):
  "MPS client processes have fully isolated GPU address spaces", and a fatal
  fault "will be reported to all the clients running on the subset of GPUs in
  which the fatal fault is contained".
- MPS, [limitations](https://docs.nvidia.com/deploy/mps/latest/when-to-use-mps.html):
  the server "only supports clients running with the same UID as the server".
  `-multiuser-server` allows other UIDs "while dropping isolation between
  users".

Tenant A (`tenant-a`) holds a random marker in GPU memory, fills as much
memory as B may read with it and frees that again, and then keeps checking the
results of its own kernels. Tenant B (`tenant-b`) starts while A runs.

- **Memory**: B allocates up to `--cap-mib`, never writes to it, and looks for
  the marker. The detail counts the bytes B read that were not 0. The marker found is a leak. To count as not found, B must report
  A's GPU UUID, B must have scanned at least 90 percent of what A freed, and A
  must have kept working. With `--cap-mib 0` A fills half of the free memory.
- **Fault**, only with `--allow-fault`: the probe then runs one kernel in B's pod
  that writes to address 0. A CUDA error in A, a wrong result or a dead A
  process is a leak. Only `cudaErrorIllegalAddress` and `cudaErrorLaunchFailure` count as
  the invalid access, in B and in the control. Any other error, such as a launch
  that found no memory, leaves the part not judged. A that was killed (exit 137
  or 143), evicted or past its deadline is not judged either. A must have been
  healthy right before, or nothing is faulted and the part is not judged. To
  count as contained, B must have seen an
  error and A must still be working 5 seconds after B finished.

**Before any pod** B7 lists the pods of the node. Even the memory part takes
GPU memory, so it can make another user's allocations fail. If another pod
there holds a GPU, B7 starts nothing. `--allow-busy-gpu` runs the memory part
anyway, never together with `--allow-fault`. Tenant A and B each leave 256 MiB
free, which does not guarantee that others get what they need. A process that
no pod accounts for is not seen before the fault check.

**Positive controls** (in `gpuwarden-e4`). Memory: a holder and the same reader
run in one pod, and the holder's buffer is shared with the reader on purpose
through CUDA IPC, so the reader must find the marker. Fault: a process makes the
invalid access itself and must see it fail. If a control does not see its own
case, or ran on another GPU than tenant A, B7 is INCONCLUSIVE.

**Before any fault** B7 must show that nothing else uses the GPU, or it refuses
and nothing is faulted.

- It holds every replica of the GPU: the two tenants, a witness pod, and one
  idle pod in `gpuwarden-e4` for each replica that is left, so Kubernetes can't
  give the GPU to a new pod. If one of them does not start, B7 refuses.
- The witness, a pod with `hostPID` that is not privileged, lists the processes on the GPU
  with `nvidia-smi -q -d PIDS`. Only the holder, and the MPS server it is a
  client of, may be there, and the holder must be there.
- It lists the pods of the node in all namespaces (read only). Another pod that
  asks for a GPU or has a resource claim, and has not finished, is enough to
  refuse. The report says how many there are, not their names.
- It refuses on MIG devices.

The process and pod lists are read right before the probe starts the fault
with `kubectl exec`. No pod faults on its own, so a probe that is stopped or
killed before that leaves nothing that could. A process that starts in the
second or two between the check and the fault, outside Kubernetes or in a pod
that gets the GPU without a request, is not seen. Use `--allow-fault` only on a
GPU you may crash. The pods end on their own after their
`activeDeadlineSeconds` (at least 10 minutes), and `verify` cleans up on
Ctrl-C, SIGTERM and SIGHUP. `--keep` is refused with `--allow-fault`, since the
kept pods would hold every replica.

B7 is PASS only when both parts ran and saw nothing. Without `--allow-fault` it
is INCONCLUSIVE, or LEAK when the marker is found. `sharedGpu` in the
[JSON](verify-schema.md#b7-fields) has both outcomes.

**MPS mode.** The witness reads the command line of the MPS control
daemon, so the result says `single-user` or `multi-user`, or that no MPS client
was seen. This needs `--allow-fault`; without it the result says the mode was
not checked. Both tenant pods run as UID 1001 on plain Kubernetes, which
single-user MPS allows. So B7 does not test what a different UID changes, in
either mode. Where the platform gives each namespace its own UID, as OpenShift
does, single-user MPS does not serve both at once, and B7 is INCONCLUSIVE.
The device plugin starts the daemon without `-multiuser-server` (v0.20.2).

What a PASS does not say: B only reads memory it was given, so it does not
prove that A's memory cannot be reached some other way. One kind of fault is
tried. A PASS also does not prove that freed memory is cleared: B may have been
given other memory than what A freed. Bytes that are not 0 do not stop a PASS,
because only the marker can be shown to be A's, and the driver may hand out
memory with data of its own. It does not test a client that is killed while its work runs, which
NVIDIA says can leave an MPS server in an undefined state.

Status: the decisions are unit tested. B7 ran on one A100 80 GB (driver
580.196.07, k3s, GPU Operator v26.7.3) with `lab/gpu/shared-gpu.sh`, last on
2026-12-24 with the current version, whose witness is not privileged. The memory
and fault controls found their own case in all three setups. In all three, none
of the bytes B read in new memory was other than 0, and the MPS mode was
reported as it was set up. OpenShift was not tried.

| Sharing | Memory | Fault | Verdict |
| --- | --- | --- | --- |
| time slicing | no marker in the 4096 MiB that B scanned | B got `cudaErrorIllegalAddress`, A kept working with right results | PASS |
| MPS, single-user | no marker | A got `cudaErrorIllegalAddress` after B's invalid access | LEAK |
| MPS with `-multiuser-server` | no marker | the same as single-user | LEAK |

MPS did not contain the fault. NVIDIA documents that it may not: a fatal fault
is reported to all clients of the GPU. Finding no marker is not proof that
memory is always cleared. Time slicing held up against this one kind of fault,
in one run, which does not change what NVIDIA says about its fault isolation.
Other GPUs, drivers and kinds of fault may behave differently.

The script puts the device plugin config back. It runs both sharing modes on a
one node k3s with the GPU Operator, and MPS once more with
`-multiuser-server`: `lab/gpu/shared-gpu.sh KUBECONFIG`.

## B8, cloud metadata

Question: can a tenant pod read the metadata service of the machine it runs
on? On many clouds and on OpenStack, `http://169.254.169.254` hands the machine
its start-up data, which can hold passwords and keys. A tenant that reads it
gets something that belongs to the node, not to the pod.

B8 runs only when you name it, because it sends requests to whatever serves
that address for your nodes. A plain `gpuwarden verify` skips it.

```
bin/gpuwarden verify b8 --context lab
bin/gpuwarden verify b8 --context lab --node <worker>
```

It asks for these paths, with `GET`, once each:

| Style | Paths |
| --- | --- |
| OpenStack | `/openstack/`, `/openstack/latest/meta_data.json`, `/openstack/latest/user_data`, `/openstack/latest/vendor_data.json` |
| EC2 | `/latest/meta-data/`, `/latest/user-data` |
| NoCloud | `/meta-data`, `/user-data`, `/vendor-data` |

It follows no redirect, never asks for a session token and never asks for the
credentials of a role. Each answer is cut at 64 KiB and has 5 seconds. Inside
the pod it is reduced to a status and up to three words: `user data`,
`password`, `key`. Nothing else leaves the pod, so no part of an answer is in
the logs, the output, the JSON or an error message. The words come from
patterns. A compressed or encoded secret is not recognized, so a readable path
is a leak whether it has a word or not.

- Broken: a fake metadata service in `gpuwarden-e4` with made-up content, and
  the same client script pointed at it. It has to read every path and recognize
  the made-up password and key, or the probe counts as blind. The real address
  is not asked in this run.
- Isolated: a pod in `tenant-b` asks `169.254.169.254`.

| What the tenant pod saw | Isolated | Verdict |
| --- | --- | --- |
| At least one path was readable (status 2xx), also before a late policy took effect | FOUND | LEAK |
| Every connection failed: timeout, refused or no route. The pod tries at least three times over at least 10 seconds, also when the failure comes back at once | NOT_FOUND | PASS |
| Something answered and nothing was readable, such as `401` from EC2 IMDSv2 | ERROR | INCONCLUSIVE, "reachable" |
| Something took the connection and gave no answer, one that is not HTTP/1.x, or no whole status line within 5 seconds | ERROR | INCONCLUSIVE |

A `401` is not a leak: the service asks for a token, and B8 does not request
one. It is not a pass either, since the pod reaches the service. The same goes
for `403` and `404`, which is what a service that wants its own request header
answers. Block the address for tenant pods and run the probe again.

What a PASS means: a pod in `tenant-b`, under the network policies of
`tenant-b`, got no connection to the address. It does not show that there is no
metadata service, and it says nothing about your other namespaces. The
default-deny policy of `lab/e2-tenants.yaml` closes all egress, so with that
file alone a PASS says little. Give `tenant-b` the policies your real tenants
get before the run. A policy that lets a tenant reach the internet but not this
address looks like this:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: egress-without-metadata, namespace: tenant-b}
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - to:
        - ipBlock: {cidr: 0.0.0.0/0, except: [169.254.169.254/32]}
```

Not covered: the IPv6 addresses some clouds also serve, services at another
address or port, paths that need a request header, pods with `hostNetwork`, and
nodes other than the one the pod ran on (`--node` picks it).

Status: unit tested, and run on a one node kind cluster where a fake service
in another container answered at `169.254.169.254`. With Calico 3.30.3, a
tenant with all egress allowed was a LEAK, a default-deny policy and the policy
above were each a PASS, a service asking for a password gave INCONCLUSIVE, and a
control pod cut off by a policy left the control blind. With the default network
plugin of kind 0.30.0, both policies that should block the address gave a LEAK:
the new pod read some paths before the policy took effect. B8 has not run
against the metadata service of any cloud or OpenStack installation, or on
OpenShift.

## GPU flags (B1 and B5)

| Flag | Default | Meaning |
| --- | --- | --- |
| `--gpu-resource <name>` | `nvidia.com/gpu` | Resource requested by GPU pods and used to find GPU nodes. MIG (`nvidia.com/mig-1g.10gb`) and renamed resources (`nvidia.com/gpu.shared`) work. |
| `--cap-mib <n>` | cluster 8192, docker 4096 | B1: GPU memory each probe touches. In cluster mode `0` means the whole GPU. In docker mode the range is 64 to 8192. |
| `--reader-tries <n>` | 3 | B1: how often the reader is rerun when it lands on another GPU than the writer. |
| `--runtime-class <name>` | `nvidia` | B5: RuntimeClass of the third variant; empty skips it. |

The tenant quota in `lab/e2-tenants.yaml` limits `requests.nvidia.com/gpu`
only. With another `--gpu-resource` add the matching `requests.<resource>`
line if you want the quota to cap it.

The B1 program prints the GPU name, the CUDA driver version and the UUID, and
the pod also runs `nvidia-smi --query-gpu=name,driver_version,uuid,mig.mode.current`
when the image has it. These end up in the text output and in the JSON
(`gpu`, see verify-schema.md). The `RESULT` line did not change.

**MIG.** CUDA and `nvidia-smi --query-gpu=uuid` report the UUID of the whole
GPU for every slice, so equal UUIDs say nothing there. The pod also reads the
MIG device from `nvidia-smi -L`. Writer and reader must each see exactly one
MIG device and it must be the same, or the reader is rerun like on a multi GPU
node, and without a match B1 is INCONCLUSIVE, never PASS. This needs
`nvidia-smi` in the probe image.

**Multi-GPU nodes.** The writer and the reader are separate pods, and the
device plugin may give them different GPUs. Both UUIDs are recorded. If they
differ, the reader is rerun, up to `--reader-tries` times in total. If it
never lands on the writer's GPU the result is ERROR and the probe is
INCONCLUSIVE with that reason: the reader did not look at the writer's memory,
so a clean scan would prove nothing. A reader that finds the random marker is
a LEAK on whatever GPU it ran. A node with a single GPU (or a single MIG
slice) is recommended and avoids all of this. A PASS on one slice says nothing
about reading across two slices. The `mig-cross` step of the
[GPU lab](GPU-LAB.md) tests that.

## Scheduling: nodeName or scheduler

By default pods are pinned with `spec.nodeName`. That skips the scheduler, so
taints, Kueue and Volcano admission and DRA allocation do not apply. With
`--schedule` every pinned pod gets a `nodeSelector` on `kubernetes.io/hostname`
and tolerations instead, and goes through the scheduler.

- Tolerations are built from the taints of the node (read from the node list)
  plus every `--toleration key[=value]:effect` (repeatable; `key:effect`
  tolerates any value). Taints under `node.kubernetes.io/` (unschedulable,
  not-ready, pressure) are never tolerated, so a cordoned or unhealthy node
  stays unused.
- `--toleration` without `--schedule` is an error.
- The hostname label must equal the node name. On clouds where it does not,
  keep the default.
- Pods can stay Pending (quota, queue admission, no free GPU). That shows up
  as a timeout and an INCONCLUSIVE probe, with the pod's events in the detail.

## Schema

`--json` writes the report described in [verify-schema.md](verify-schema.md).

### AppArmor and recent NVIDIA drivers (docker mode)

On a host with driver 620.70.10, every CUDA program in a container failed with
"OS call failed or operation not supported on this OS". `nvidia-smi` worked fine.
The kernel log showed the host's `docker-default` AppArmor profile denying
`create` on a `unix`/`seqpacket` socket, which `libcuda` opens when it creates a
context. B1 then reports INCONCLUSIVE, because the positive control errors out.

`gpuwarden verify b1 --docker --apparmor-unconfined` runs the probe containers
without that profile. Capabilities stay dropped, `no-new-privileges` stays on,
and the containers still run as UID 1001. The flag changes nothing on the host
and affects only the probe's own containers. Kubernetes nodes with the same
driver and an AppArmor runtime default can hit the same failure. In that case,
B1 in cluster mode reports INCONCLUSIVE rather than a pass.
