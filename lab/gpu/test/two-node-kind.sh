#!/usr/bin/env bash
# Tries lab/gpu/two-node.sh without a GPU: a two node kind cluster with made-up
# nvidia.com/gpu capacity, GPU labels, a ClusterPolicy definition and a stand-in
# for dcgm-exporter. It deletes the cluster at the end.
#
#   GPUWARDEN_BIN=/path/gpuwarden lab/gpu/test/two-node-kind.sh NAME WORKDIR [STEPS]
#
# A cluster of that name that exists already is used and left in place.
# KIND names the kind binary. STEPS is a --only list for two-node.sh.
set -euo pipefail

[ $# -ge 2 ] || { echo "usage: $0 CLUSTER_NAME WORKDIR [STEPS]" >&2; exit 2; }
NAME="$1"
WORK="$(mkdir -p "$2" && cd "$2" && pwd)"
STEPS="${3:-}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KIND="${KIND:-kind}"
[ -x "${GPUWARDEN_BIN:-}" ] || { echo "set GPUWARDEN_BIN to a linux binary" >&2; exit 2; }
# shellcheck source=../pins.sh
. "$HERE/../pins.sh"
KUBE="$WORK/kubeconfig"
FEEDER=""

MADE=0
# shellcheck disable=SC2317,SC2329  # called by the trap
cleanup() {
  local rc=$?
  [ -z "$FEEDER" ] || kill "$FEEDER" 2>/dev/null || true
  [ "$MADE" = 1 ] && [ "${KEEP:-0}" != 1 ] || return 0
  "$KIND" delete cluster --name "$NAME" --kubeconfig "$KUBE" || {
    {
      echo "the kind cluster $NAME is still there. Look at it with:"
      printf '  docker ps -a --filter name=%q\n' "$NAME-"
      echo "and delete it with:"
      printf '  %q delete cluster --name %q --kubeconfig %q\n' "$KIND" "$NAME" "$KUBE"
      echo 'Docker may say "could not kill container: tried to kill container, but did not receive an exit'
      echo 'event". Try the delete again later: that has worked.'
    } >&2
    [ "$rc" != 0 ] || exit 1
  }
}
trap cleanup EXIT
# A list that cannot be read is not an empty one.
clusters="$("$KIND" get clusters)" || { echo "could not list the kind clusters" >&2; exit 1; }
if ! grep -x "$NAME" <<<"$clusters" >/dev/null; then
  cat >"$WORK/kind.yaml" <<'YAML'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes: [{role: control-plane}, {role: worker}]
YAML
  MADE=1 # before, so that a create that fails halfway is cleaned up
  "$KIND" create cluster --name "$NAME" --config "$WORK/kind.yaml" --kubeconfig "$KUBE" --wait 180s
fi
[ -s "$KUBE" ] || { echo "the kubeconfig is empty" >&2; exit 1; }
kc() { kubectl --kubeconfig "$KUBE" --context "kind-$NAME" --request-timeout=30s "$@"; }
N1="$NAME-control-plane"
N2="$NAME-worker"
kc taint node "$N1" node-role.kubernetes.io/control-plane:NoSchedule- 2>/dev/null || true
for n in "$N1" "$N2"; do
  kc label node "$n" nvidia.com/gpu.present=true nvidia.com/gpu.replicas=1 nvidia.com/gpu.product=Fake nvidia.com/gpu.memory=81920 nvidia.com/cuda.driver-version.full=580.105.08 --overwrite
  kc patch node "$n" --subresource=status --type=merge -p '{"status":{"capacity":{"nvidia.com/gpu":"1"},"allocatable":{"nvidia.com/gpu":"1"}}}'
done
kc apply -f - <<YAML
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata: {name: nvidia}
handler: nvidia
---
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
spec: {selector: {app: nvidia-dcgm-exporter}, internalTrafficPolicy: Local, ports: [{port: 9400}]}
---
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: gpw-fake-exporter, namespace: gpu-operator}
spec:
  selector: {matchLabels: {app: nvidia-dcgm-exporter, gpw-fake: "true"}}
  template:
    metadata: {labels: {app: nvidia-dcgm-exporter, gpw-fake: "true"}}
    spec:
      terminationGracePeriodSeconds: 1
      containers:
        - name: exporter
          image: $IMAGE_BUSYBOX
          command: [sh, -c, "mkdir -p /tmp/www && touch /tmp/www/metrics && exec httpd -f -p 9400 -h /tmp/www"]
          ports: [{containerPort: 9400}]
---
# For GPW-067, which reads the objects: the exporter as the operator deploys it.
# No node takes it, so its image is never pulled.
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: nvidia-dcgm-exporter, namespace: gpu-operator}
spec:
  selector: {matchLabels: {app: nvidia-dcgm-exporter}}
  template:
    metadata: {labels: {app: nvidia-dcgm-exporter}}
    spec:
      nodeSelector: {gpw-no-such-label: "true"}
      containers:
        - name: nvidia-dcgm-exporter
          image: nvcr.io/nvidia/k8s/dcgm-exporter:4.9.0-4.9.0-distroless
          env: [{name: DCGM_EXPORTER_KUBERNETES, value: "true"}]
          ports: [{containerPort: 9400}]
          # Without the kubelet's pod list it names no pods.
          volumeMounts: [{name: pod-resources, mountPath: /var/lib/kubelet/pod-resources, readOnly: true}]
      volumes: [{name: pod-resources, hostPath: {path: /var/lib/kubelet/pod-resources}}]
YAML
kc wait --for=condition=Established crd/clusterpolicies.nvidia.com --timeout=60s
kc apply -f - <<'YAML'
apiVersion: nvidia.com/v1
kind: ClusterPolicy
metadata: {name: cluster-policy}
spec: {toolkit: {enabled: false}, devicePlugin: {enabled: true}, cdi: {enabled: true}}
YAML
kc -n gpu-operator rollout status ds/gpw-fake-exporter --timeout=180s

# Every few seconds each stand-in exporter gets the pods of its node that hold
# a GPU: a pod named busy-* is at 100%, another one at 0%.
feed() {
  local pod node
  while true; do
    kc get pods -A -o json >"$WORK/pods.json" 2>/dev/null || { sleep 5; continue; }
    while read -r pod node; do
      python3 -I - "$WORK/pods.json" "$node" <<'PY' | kc -n gpu-operator exec -i "$pod" -- sh -c 'cat >/tmp/www/next && mv /tmp/www/next /tmp/www/metrics' >/dev/null 2>&1 || true
import json, sys
for p in json.load(open(sys.argv[1]))["items"]:
    c = p["spec"]["containers"][0]
    if p["spec"].get("nodeName") != sys.argv[2] or p["status"].get("phase") != "Running":
        continue
    if "nvidia.com/gpu" not in c.get("resources", {}).get("limits", {}):
        continue
    busy = p["metadata"]["name"].startswith("busy")
    labels = 'gpu="0",UUID="GPU-fake",container="%s",namespace="%s",pod="%s"' % (c["name"], p["metadata"]["namespace"], p["metadata"]["name"])
    print("DCGM_FI_DEV_GPU_UTIL{%s} %d" % (labels, 100 if busy else 0))
    print("DCGM_FI_DEV_FB_USED{%s} %d" % (labels, 2048 if busy else 0))
PY
    done < <(kc -n gpu-operator get pods -l gpw-fake=true -o 'jsonpath={range .items[*]}{.metadata.name} {.spec.nodeName}{"\n"}{end}')
    sleep 5
  done
}
feed &
FEEDER=$!

rc=0
env LAB_ALLOW_NONROOT=1 LAB_HOME="$WORK/home" GPUWARDEN_BIN="$GPUWARDEN_BIN" \
  LAB_CLUSTER_KUBECONFIG="$KUBE" LAB_FAKE="$HERE/fake-cluster.sh" LAB_N1="$N1" LAB_N2="$N2" \
  "$HERE/../two-node.sh" --results "$WORK/results" ${STEPS:+--only "$STEPS"} || rc=$?
echo "two-node.sh exit $rc"
exit "$rc"
