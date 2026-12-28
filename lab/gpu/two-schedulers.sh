#!/usr/bin/env bash
# Shows GPW-081 on a k3s node with one NVIDIA GPU and a working device plugin:
# it fires while Slurm and Kubernetes can both hand out the GPU, and stays quiet
# when the node is kept for one of them. Slurm is not installed. A stand-in
# NodeSet definition and a pod with a slurmd container are enough for the rule.
#
# usage: two-schedulers.sh KUBECONFIG GPUWARDEN_BINARY
#
# It refuses a cluster with more than one node or with Slinky installed, and
# removes what it made when it ends. On a cluster with more nodes, GPW081_NODE
# names the one to use; both pods are pinned to it.
set -euo pipefail

[ $# -eq 2 ] || { echo "usage: $0 KUBECONFIG GPUWARDEN_BINARY" >&2; exit 2; }
KUBE="$1"
GW="$2"
[ -s "$KUBE" ] || { echo "kubeconfig $KUBE is empty or missing" >&2; exit 2; }
[ -x "$GW" ] || { echo "no gpuwarden binary at $GW" >&2; exit 2; }
CTX="$(kubectl --kubeconfig "$KUBE" config current-context)"
[ -n "$CTX" ] || { echo "the kubeconfig has no current context" >&2; exit 2; }
kc() { timeout 120 kubectl --kubeconfig "$KUBE" --context "$CTX" "$@"; }

NS=gpw081-slurm
TENANT=gpw081-tenant
CRD=nodesets.slinky.slurm.net
TAINT=gpuwarden-lab/slurm
BRIDGE=slinky.slurm.net/managed-node
IMAGE="${IMAGE:-docker.io/library/busybox:1.37}"
OUT="$(mktemp -d)"

NODE="${GPW081_NODE:-}"
if [ -z "$NODE" ]; then
  [ "$(kc get nodes -o name | wc -l)" -eq 1 ] || { echo "this needs a cluster with one node, or GPW081_NODE" >&2; exit 2; }
  NODE="$(kc get nodes -o 'jsonpath={.items[0].metadata.name}')"
fi
GPUS="$(kc get node "$NODE" -o 'jsonpath={.status.allocatable.nvidia\.com/gpu}')"
[ "$GPUS" = 1 ] || { echo "node $NODE offers '${GPUS}' nvidia.com/gpu, this needs exactly 1" >&2; exit 2; }
# A lookup that fails (forbidden, refused, timed out) is not "not there": the
# cleanup below deletes these.
for have in "crd/$CRD" "namespace/$NS" "namespace/$TENANT"; do
  found="$(kc get "$have" --ignore-not-found -o name)" || { echo "cannot tell whether $have exists, not touching this cluster" >&2; exit 2; }
  if [ -n "$found" ]; then
    echo "$have is there already, not touching this cluster. Look: kubectl get $have -o yaml. Delete it, if it is yours: kubectl delete $have" >&2
    exit 2
  fi
done
# Cleanup removes both taints, so one that is there already is someone else's.
taints() { kc get node "$NODE" -o 'jsonpath={range .spec.taints[*]}{.key}{"\n"}{end}'; }
HAVE="$(taints)" || { echo "cannot read the taints of node $NODE, not touching this cluster" >&2; exit 2; }
for t in "$TAINT" "$BRIDGE"; do
  if grep -qxF "$t" <<<"$HAVE"; then echo "node $NODE has the taint $t already, not touching this cluster" >&2; exit 2; fi
done
# The device nodes reach a pod through the NVIDIA runtime.
RUNTIME=""
if [ "${GPW081_FAKE:-0}" != 1 ] && kc get runtimeclass nvidia >/dev/null 2>&1; then RUNTIME="runtimeClassName: nvidia"; fi

# Only what this run created is deleted. Each flag is set after its create.
MADE_NS=()
MADE_CRD=0
cleanup() {
  local rc=$? left t ns
  set +e
  for ns in ${MADE_NS[@]+"${MADE_NS[@]}"}; do
    kc delete namespace "$ns" --ignore-not-found --wait=true ||
      { echo "WARNING: delete namespace $ns by hand: kubectl delete namespace $ns" >&2; rc=1; }
  done
  if [ "$MADE_CRD" = 1 ]; then
    # Deleting the definition deletes every NodeSet, also one of somebody else.
    if left="$(kc get nodesets.slinky.slurm.net -A -o name)" && [ -z "$left" ]; then
      kc delete crd "$CRD" --ignore-not-found || rc=1
    else
      echo "WARNING: $CRD is left: a NodeSet is left, or they could not be listed. Look: kubectl get nodesets.slinky.slurm.net -A. Delete it, if none is left: kubectl delete crd $CRD" >&2
      rc=1
    fi
  fi
  # One at a time: kubectl removes none when one of them is not there.
  for t in "$TAINT" "$BRIDGE"; do kc taint node "$NODE" "$t-" >/dev/null 2>&1; done
  if ! left="$(taints)"; then left="$TAINT"$'\n'"$BRIDGE"; fi
  for t in "$TAINT" "$BRIDGE"; do
    if grep -qxF "$t" <<<"$left"; then
      echo "WARNING: the taint $t may still be on node $NODE and block new pods. Remove it with:" >&2
      echo "  kubectl --kubeconfig $KUBE --context $CTX taint node $NODE $t-" >&2
      rc=1
    fi
  done
  echo "reports are in $OUT"
  exit "$rc"
}
trap cleanup EXIT

# create, not apply: it fails when the object is there, so nothing is adopted.
# A create that fails without saying whether it worked is left for a person.
failed() { echo "could not create $1. If it is there now, look before you delete it: kubectl get $1 -o yaml" >&2; exit 1; }
kc create -f - <<YAML || failed "crd/$CRD"
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: $CRD}
spec:
  group: slinky.slurm.net
  scope: Namespaced
  names: {plural: nodesets, singular: nodeset, kind: NodeSet}
  versions:
    - name: v1beta1
      served: true
      storage: true
      schema:
        openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}
YAML
MADE_CRD=1
for ns in "$NS" "$TENANT"; do
  kc create namespace "$ns" >/dev/null || failed "namespace/$ns"
  MADE_NS+=("$ns")
done
kc wait --for=condition=Established "crd/$CRD" --timeout=60s
kc apply -f - <<YAML
apiVersion: slinky.slurm.net/v1beta1
kind: NodeSet
metadata: {name: gpu, namespace: $NS}
spec: {controllerRef: {name: slurm}}
YAML

worker() { # GPUS_REQUESTED (0 or 1)
  local res=""
  if [ "$1" = 1 ]; then res="resources: {limits: {nvidia.com/gpu: 1}}"; fi
  kc -n "$NS" delete pod gpu-0 --ignore-not-found --wait=true
  kc apply -f - <<YAML
apiVersion: v1
kind: Pod
metadata: {name: gpu-0, namespace: $NS}
spec:
  $RUNTIME
  nodeSelector: {kubernetes.io/hostname: $NODE}
  automountServiceAccountToken: false
  terminationGracePeriodSeconds: 1
  tolerations: [{key: $TAINT, operator: Exists}, {key: $BRIDGE, operator: Exists}]
  containers:
    - name: slurmd
      image: $IMAGE
      command: ["sleep", "3600"]
      securityContext: {privileged: true}
      $res
YAML
  kc -n "$NS" wait --for=condition=Ready pod/gpu-0 --timeout=100s
}
tenant() {
  kc apply -f - <<YAML
apiVersion: v1
kind: Pod
metadata: {name: job, namespace: $TENANT}
spec:
  $RUNTIME
  nodeSelector: {kubernetes.io/hostname: $NODE}
  automountServiceAccountToken: false
  terminationGracePeriodSeconds: 1
  tolerations: [{key: $TAINT, operator: Exists}, {key: $BRIDGE, operator: Exists}]
  containers:
    - name: c
      image: $IMAGE
      command: ["sleep", "3600"]
      resources: {limits: {nvidia.com/gpu: 1}}
YAML
  kc -n "$TENANT" wait --for=condition=Ready pod/job --timeout=100s
}
drop_tenant() { kc -n "$TENANT" delete pod job --ignore-not-found --wait=true; }

BAD=0
expect() { # NAME finding|note|quiet
  local f="$OUT/$1.json" rc=0 got
  timeout 300 "$GW" scan --live --cli kubectl --kubeconfig "$KUBE" --context "$CTX" --json "$f" >"$OUT/$1.txt" 2>&1 || rc=$?
  [ -s "$f" ] || { cat "$OUT/$1.txt"; echo "the scan wrote no report (exit $rc)" >&2; exit 1; }
  got="$(python3 -I -c 'import json,sys
r = json.load(open(sys.argv[1]))
if any(s["ruleId"] == "GPW-081" for s in r.get("skippedRules") or []): print("skipped")
elif any(f["ruleId"] == "GPW-081" for f in r["findings"]): print("finding")
elif any(n["ruleId"] == "GPW-081" for n in r.get("notes") or []): print("note")
else: print("quiet")' "$f")"
  if [ "$got" = "$2" ]; then echo "PASS $1: $got"; else echo "FAIL $1: got $got, want $2"; BAD=1; fi
  grep -h "GPW-081" "$OUT/$1.txt" || true
}

# 1. Positive control: the worker sees the GPU without asking for it, and
# Kubernetes gives the same GPU to a tenant.
worker 0
tenant
# GPW081_FAKE=1: a trial on a cluster without a GPU, so there is no device.
[ "${GPW081_FAKE:-0}" = 1 ] || kc -n "$NS" exec gpu-0 -- ls /dev/nvidia0
echo "both pods run on the one GPU"
expect open finding
drop_tenant

# 2. The worker requests the GPU: Kubernetes has none left.
worker 1
expect worker-holds-the-gpu quiet

# 3. A taint of the operator's own, and no tenant pod: not judged.
kc taint node "$NODE" "$TAINT=yes:NoSchedule"
worker 0
expect tainted note
# 4. A tenant that adds the toleration gets the GPU.
tenant
expect tainted-but-tolerated finding
drop_tenant
kc taint node "$NODE" "$TAINT-"

# 5. A slurm-bridge node without a worker pod, shared by another scheduler.
# NoSchedule, not the NoExecute of slurm-bridge, which would evict the device
# plugin here.
kc -n "$NS" delete pod gpu-0 --wait=true
kc taint node "$NODE" "$BRIDGE=slurm-bridge-scheduler:NoSchedule"
expect bridge-node-empty quiet
tenant
expect bridge-node-other-scheduler finding

[ "$BAD" = 0 ] || { echo "some cases failed" >&2; exit 1; }
echo "all cases passed"
