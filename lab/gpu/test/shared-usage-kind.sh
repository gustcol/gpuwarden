#!/usr/bin/env bash
# Tries lab/gpu/shared-usage.sh without a GPU: a one node kind cluster with
# made-up nvidia.com/gpu capacity, a ClusterPolicy definition and a stand-in for
# dcgm-exporter. It deletes the cluster at the end, and when it cannot, it says
# how to and exits with an error.
#
#   GPUWARDEN_BIN=/path/gpuwarden lab/gpu/test/shared-usage-kind.sh NAME WORKDIR
#
# KIND names the kind binary. KIND_CONFIG is a kind config file: a host whose
# Docker stores on ZFS needs one with localStorageCapacityIsolation: false.
# KEEP=1 keeps the cluster. PHASE_S (default 60), SAMPLE_S and FAKE_BROKEN go to
# the script.
set -euo pipefail

[ $# -ge 2 ] || { echo "usage: $0 CLUSTER_NAME WORKDIR" >&2; exit 2; }
NAME="$1"
WORK="$(mkdir -p "$2" && cd "$2" && pwd)"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KIND="${KIND:-kind}"
[ -x "${GPUWARDEN_BIN:-}" ] || { echo "set GPUWARDEN_BIN to a linux binary" >&2; exit 2; }
# shellcheck source=../pins.sh
. "$HERE/../pins.sh"
KUBE="$WORK/kube/kubeconfig"
FEEDER=""
mkdir -p "$WORK/kube"

# shellcheck disable=SC2317,SC2329  # called by the trap
cleanup() {
  local rc=$?
  [ -z "$FEEDER" ] || kill "$FEEDER" 2>/dev/null || true
  [ "${KEEP:-0}" = 1 ] && return
  # Docker sometimes fails to stop a kind node the first time.
  delete() { "$KIND" delete cluster --name "$NAME" --kubeconfig "$KUBE"; }
  delete || { sleep 60; delete; } || {
    {
      echo "the kind cluster $NAME is still there. Look at it with:"
      printf '  docker ps -a --filter name=%q\n' "$NAME-control-plane"
      echo "and delete it with:"
      printf '  %q delete cluster --name %q --kubeconfig %q\n' "$KIND" "$NAME" "$KUBE"
      echo "and if that fails too, remove its node container:"
      printf '  docker rm -f -v %q\n' "$NAME-control-plane"
      echo 'Docker may say "could not kill container: tried to kill container, but did not receive an exit'
      echo 'event". Try the delete again later: that has worked.'
    } >&2
    [ "$rc" != 0 ] || exit 1
  }
}

# A list that cannot be read is not an empty one, and the trap comes after this:
# only a cluster that this run creates is ever deleted.
clusters="$("$KIND" get clusters)" || { echo "could not list the kind clusters" >&2; exit 1; }
if grep -x "$NAME" <<<"$clusters" >/dev/null; then
  echo "there is a kind cluster named $NAME already: give another name" >&2
  exit 2
fi
trap cleanup EXIT
config=()
[ -z "${KIND_CONFIG:-}" ] || config=(--config "$KIND_CONFIG")
"$KIND" create cluster --name "$NAME" --kubeconfig "$KUBE" --wait 180s "${config[@]}"
[ -s "$KUBE" ] || { echo "the kubeconfig is empty" >&2; exit 1; }
kc() { kubectl --kubeconfig "$KUBE" --context "kind-$NAME" --request-timeout=30s "$@"; }
NODE="$NAME-control-plane"
kc label node "$NODE" nvidia.com/gpu.present=true nvidia.com/gpu.replicas=1 --overwrite
kc patch node "$NODE" --subresource=status --type=merge -p '{"status":{"capacity":{"nvidia.com/gpu":"1"},"allocatable":{"nvidia.com/gpu":"1"}}}'
# In a file of its own: the stand-in operator creates it again on restore.
cat >"$WORK/exporter-ds.yaml" <<YAML
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: nvidia-dcgm-exporter, namespace: gpu-operator}
spec:
  selector: {matchLabels: {app: nvidia-dcgm-exporter}}
  template:
    metadata: {labels: {app: nvidia-dcgm-exporter}}
    spec:
      terminationGracePeriodSeconds: 1
      containers:
        - name: nvidia-dcgm-exporter
          image: $IMAGE_BUSYBOX
          command: [sh, -c, "mkdir -p /tmp/www && touch /tmp/www/metrics && exec httpd -f -p 9400 -h /tmp/www"]
          ports: [{containerPort: 9400}]
YAML
kc apply -f - <<YAML
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: clusterpolicies.nvidia.com}
spec:
  group: nvidia.com
  scope: Cluster
  names: {plural: clusterpolicies, singular: clusterpolicy, kind: ClusterPolicy}
  versions: [{name: v1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}]
---
apiVersion: v1
kind: Namespace
metadata: {name: gpu-operator}
---
apiVersion: v1
kind: Service
metadata: {name: nvidia-dcgm-exporter, namespace: gpu-operator}
spec: {selector: {app: nvidia-dcgm-exporter}, ports: [{port: 9400}]}
---
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: nvidia-device-plugin-mps-control-daemon, namespace: gpu-operator}
spec:
  selector: {matchLabels: {app: nvidia-device-plugin-mps-control-daemon}}
  template:
    metadata: {labels: {app: nvidia-device-plugin-mps-control-daemon}}
    spec:
      terminationGracePeriodSeconds: 1
      containers: [{name: mps-control-daemon-ctr, image: "$IMAGE_BUSYBOX", command: [sleep, "86400"]}]
YAML
kc wait --for=condition=Established crd/clusterpolicies.nvidia.com --timeout=60s
kc apply -f - <<'YAML'
apiVersion: nvidia.com/v1
kind: ClusterPolicy
metadata: {name: cluster-policy}
spec: {devicePlugin: {enabled: true}, dcgmExporter: {enabled: true}}
YAML
kc create -f "$WORK/exporter-ds.yaml"
kc -n gpu-operator rollout status ds/nvidia-dcgm-exporter --timeout=180s

# Every few seconds the stand-in exporter gets samples shaped after what one
# A100 showed. By default the last pod is named, with the metric names before
# 4.9.0. With virtual GPUs every pod is, with the names of 4.9.0, and reads 0
# unless hostPID and the pod UID option are both on. The share each pod gets
# then is made up: the load split evenly.
feed() {
  local pod
  while true; do
    sleep 2
    local app=nvidia-dcgm-exporter
    ! kc -n gpu-operator get pod gpw-uid >/dev/null 2>&1 || app=gpw-uid
    kc -n gpu-operator get pods -l "app=$app" -o json >"$WORK/exporter.json" 2>/dev/null || continue
    kc get pods -A -l gpw-lab/load=true -o json >"$WORK/loads.json" 2>/dev/null || continue
    pod="$(kc -n gpu-operator get pods -l "app=$app" -o 'jsonpath={.items[0].metadata.name}' 2>/dev/null)" || continue
    python3 -I - "$WORK/exporter.json" "$WORK/loads.json" <<'PY' | kc -n gpu-operator exec -i "$pod" -- sh -c 'cat >/tmp/www/next && mv /tmp/www/next /tmp/www/metrics' >/dev/null 2>&1 || true
import json, sys
exporters = json.load(open(sys.argv[1]))["items"]
spec = exporters[-1]["spec"]
env = {e["name"]: e.get("value") for e in spec["containers"][0].get("env", [])}
virtual = env.get("KUBERNETES_VIRTUAL_GPUS") == "true"
per_pod = bool(spec.get("hostPID")) and env.get("DCGM_EXPORTER_KUBERNETES_ENABLE_POD_UID") == "true"
loads = sorted((p for p in json.load(open(sys.argv[2]))["items"] if p["status"].get("phase") == "Running"),
               key=lambda p: p["metadata"]["namespace"])
busy = [(p["metadata"].get("annotations") or {}).get("gpw-lab/busy") == "true" for p in loads]
device = 90 if any(busy) else 0
base = 'gpu="0",UUID="GPU-11111111-2222-3333-4444-555555555555",Hostname="%s"' % spec.get("nodeName", "")
def out(metric, extra, value):
    # util is in percent and memory in MiB here; 4.9.0 writes a ratio and bytes.
    if virtual:
        metric, value = {"util": ("DCGM_FI_DEV_GPU_UTIL_RATIO", value / 100),
                         "fb": ("DCGM_FI_DEV_FB_USED_BYTES", value * 1048576)}[metric]
    else:
        metric = {"util": "DCGM_FI_DEV_GPU_UTIL", "fb": "DCGM_FI_DEV_FB_USED"}[metric]
    print("%s{%s%s} %g" % (metric, base, extra, value))
def who(p, i):
    return ',container="load",namespace="%s",pod="%s"' % (p["metadata"]["namespace"], p["metadata"]["name"])
if not loads or virtual:
    out("util", "", device)
    out("fb", "", 300 * len(loads))
for i, p in enumerate(loads):
    if virtual:
        share = device // sum(busy) if busy[i] else 0
        out("util", who(p, i) + ',vgpu="%d"' % i, share if per_pod else 0)
        out("fb", who(p, i) + ',vgpu="%d"' % i, 300 if per_pod else 0)
    elif i == len(loads) - 1:
        out("util", who(p, i), device)
        out("fb", who(p, i), 300 * len(loads))
PY
  done
}
# A process group of its own: it stands for something in the cluster, which a
# Ctrl-C on this terminal does not reach.
set -m
feed &
FEEDER=$!
set +m

rc=0
env GPUWARDEN_SHA256="$(sha256sum "$GPUWARDEN_BIN" | cut -c1-64)" KIND_NODE="$NODE" LAB_HOME="$WORK" FAKE_EXPORTER_DS="$WORK/exporter-ds.yaml" NVIDIA_SMI="$HERE/nvidia-smi" FAKE_GPU_DIR="$WORK/fake-gpu" \
  LAB_STANDINS="$HERE/shared-usage-fake.sh" PHASE_S="${PHASE_S:-60}" SAMPLE_S="${SAMPLE_S:-5}" \
  STEADY_SECONDS="${STEADY_SECONDS:-10}" EXPORTER_WAIT_S="${EXPORTER_WAIT_S:-90}" \
  "$HERE/../shared-usage.sh" --results "$WORK/results" || rc=$?
echo "shared-usage.sh exit $rc"
exit "$rc"
