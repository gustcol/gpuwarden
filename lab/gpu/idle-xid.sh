#!/usr/bin/env bash
# Checks ANM-008 (idle GPU) and ANM-009 (driver fault) on real hardware.
#
# Usage: idle-xid.sh KUBECONFIG [OUTPUT_DIR]
# Run it on the node of a one-node k3s with the GPU Operator. It needs
# kubectl, nvidia-smi, curl, python3 and a gpuwarden built from this tree
# (GPUWARDEN=/path/to/gpuwarden, or on PATH). It takes about 10 minutes.
#
# 1. A pod asks for a GPU and does nothing. ANM-008 must name it.
# 2. Another pod asks for a GPU and writes to an address it does not have, from
#    its own CUDA kernel (Xid 31 or 13; only its own context dies). ANM-009
#    must name it, and not the first pod.
#
# It refuses to run when another process or pod uses a GPU. It only creates the
# namespace gpw-idle-xid and deletes it at the end. The records stay in
# OUTPUT_DIR.
#
# Exit: 0 both checks passed, 1 a check failed, 4 could not tell, 2 refused.
set -euo pipefail

NS=gpw-idle-xid
GPU_NS="${GPU_NS:-gpu-operator}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=pins.sh
. "$here/pins.sh"

refuse() { echo "REFUSED: $*" >&2; exit 2; }
cant() { echo "CANNOT TELL: $*" >&2; exit 4; }
say() { echo "[$(date -u +%H:%M:%S)] $*"; }

[ $# -ge 1 ] && [ $# -le 2 ] || refuse "usage: idle-xid.sh KUBECONFIG [OUTPUT_DIR]"
KUBECONFIG_FILE="$1"
# An empty kubeconfig makes kubectl talk to localhost:8080.
[ -s "$KUBECONFIG_FILE" ] || refuse "$KUBECONFIG_FILE is missing or empty"
GPUWARDEN="${GPUWARDEN:-$(command -v gpuwarden || true)}"
[ -n "$GPUWARDEN" ] && [ -x "$GPUWARDEN" ] || refuse "set GPUWARDEN to the binary to test"
{ "$GPUWARDEN" anomaly -h 2>&1 || true; } | grep -q idle-after || refuse "$GPUWARDEN has no --idle-after: build it from this tree"
for tool in kubectl nvidia-smi curl python3; do command -v "$tool" >/dev/null || refuse "missing tool: $tool"; done

CTX="$(kubectl --kubeconfig "$KUBECONFIG_FILE" config current-context)" || refuse "the kubeconfig has no current context"
[ -n "$CTX" ] || refuse "the kubeconfig has no current context"
kc() { kubectl --kubeconfig "$KUBECONFIG_FILE" --context "$CTX" --request-timeout=30s "$@"; }
server="$(kc config view --minify -o 'jsonpath={.clusters[0].cluster.server}')"
[[ "$server" =~ ^https://(127\.0\.0\.1|localhost|\[::1\]):[0-9]+$ ]] || refuse "the server is '$server', not a k3s on this machine"
version="$(kc version -o json)" || refuse "the cluster does not answer"
grep -q '+k3s' <<<"$version" || refuse "the server is not k3s"
nodes="$(kc get nodes -o name)"
[ "$(grep -c . <<<"$nodes")" = 1 ] || refuse "this needs a one-node cluster"
NODE="${nodes#node/}"
[ "$(kc get node "$NODE" -o 'jsonpath={.status.allocatable.nvidia\.com/gpu}')" -ge 1 ] 2>/dev/null \
  || refuse "the node has no allocatable nvidia.com/gpu"

apps="$(nvidia-smi --query-compute-apps=pid,process_name --format=csv,noheader)" || refuse "nvidia-smi failed"
[ -z "$apps" ] || refuse "processes use the GPU: $apps"
holders="$(kc get pods -A -o json | python3 -I -c 'import json,sys
for p in json.load(sys.stdin)["items"]:
    if p["status"].get("phase") in ("Succeeded", "Failed"):
        continue
    cs = p["spec"].get("containers", []) + p["spec"].get("initContainers", [])
    if any(k.startswith("nvidia.com/") for c in cs for k in c.get("resources", {}).get("limits", {})):
        print(p["metadata"]["namespace"] + "/" + p["metadata"]["name"])')"
[ -z "$holders" ] || refuse "pods hold a GPU: $holders"
# A failed lookup is not an absent namespace: the cleanup below deletes it.
found="$(kc get namespace "$NS" --ignore-not-found -o name)" || refuse "cannot tell whether namespace $NS exists"
[ -z "$found" ] || refuse "namespace $NS exists already"

ip="$(kc -n "$GPU_NS" get service nvidia-dcgm-exporter -o 'jsonpath={.spec.clusterIP}')" || refuse "no nvidia-dcgm-exporter service in $GPU_NS"
URL="http://$ip:9400/metrics"
metrics="$(curl --silent --show-error --fail --max-time 20 "$URL")" || refuse "dcgm-exporter does not answer on $URL"
# The same code again would look like no new fault.
if grep -Eq '^DCGM_FI_DEV_XID_ERRORS?\{.*\} [1-9]' <<<"$metrics"; then
  refuse "dcgm-exporter already holds an Xid. Restart it first: kubectl -n $GPU_NS rollout restart ds/nvidia-dcgm-exporter"
fi

OUT="${2:-$(mktemp -d)}"
mkdir -p "$OUT"
REC="$OUT/telemetry.jsonl"
[ ! -e "$REC" ] || refuse "$REC exists already"

recorder=""
made=0
stop_recording() {
  [ -n "$recorder" ] || return 0
  touch "$OUT/stop"
  wait "$recorder" || true
  recorder=""
}
cleanup() {
  stop_recording
  if [ "$made" = 1 ]; then
    kc delete namespace "$NS" --ignore-not-found --wait=true --timeout=120s >/dev/null \
      || echo "WARNING: delete namespace $NS by hand" >&2
  fi
  say "records and logs are in $OUT"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
kc create namespace "$NS" >/dev/null || refuse "could not create namespace $NS. If it is there now, look before you delete it: kubectl get all -n $NS"
made=1

# One agent round every 15s. It reads the pod list from a file, so no image of
# the agent is needed. A round without a fresh pod list is left out.
record() {
  rm -f "$OUT/stop"
  while [ ! -e "$OUT/stop" ]; do
    if kc get pods -A -o json >"$OUT/pods.json"; then
      "$GPUWARDEN" agent --once --node "$NODE" --kube off --pods-file "$OUT/pods.json" --dcgm-url "$URL" \
        --listen "" --out "$REC" >>"$OUT/agent.log" 2>&1 || true
    fi
    sleep 15
  done
}

kc -n "$NS" apply -f - >/dev/null <<'YAML'
apiVersion: v1
kind: ConfigMap
metadata: {name: fault-src}
data:
  fault.cu: |
    #include <cuda_runtime.h>
    #include <stdio.h>
    // One write to an address this context has not mapped.
    __global__ void poke(int *p) { *p = 1; }
    int main() {
      poke<<<1, 1>>>(reinterpret_cast<int *>(0x10));
      cudaError_t e = cudaDeviceSynchronize();
      printf("FAULT %s\n", cudaGetErrorName(e));
      return e == cudaSuccess;
    }
YAML

gpu_pod() { # NAME SHELL_COMMAND
  kc -n "$NS" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: {name: $1}
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  terminationGracePeriodSeconds: 1
  volumes: [{name: src, configMap: {name: fault-src}}]
  containers:
    - name: main
      image: $IMAGE_CUDA_PINNED
      command: ["/bin/sh", "-c", "$2"]
      volumeMounts: [{name: src, mountPath: /src, readOnly: true}]
      securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: ["ALL"]}}
      resources:
        limits: {nvidia.com/gpu: "1"}
YAML
}
running() { kc -n "$NS" wait --for=condition=Ready "pod/$1" --timeout=600s --request-timeout=610s >/dev/null; }

say "starting a pod that holds a GPU and does nothing"
gpu_pod idle-holder "exec sleep 900"
running idle-holder || cant "idle-holder did not start"
record &
recorder=$!
say "recording it for 4 minutes"
sleep 240
kc -n "$NS" delete pod idle-holder --wait=true --timeout=90s >/dev/null || cant "could not delete idle-holder"

say "starting the pod that faults after a minute"
# It compiles, waits so that it is recorded holding the GPU, faults and stays.
gpu_pod xid-thrower "nvcc -o /tmp/fault /src/fault.cu && sleep 60 && { /tmp/fault; echo DONE \$?; sleep 600; }"
running xid-thrower || cant "xid-thrower did not start"
faulted() { kc -n "$NS" logs xid-thrower >"$OUT/xid-thrower.log" 2>&1 && grep -q '^DONE' "$OUT/xid-thrower.log"; }
for _ in $(seq 60); do faulted && break; sleep 5; done
faulted || cant "the fault program did not run, see xid-thrower.log"
grep -q '^DONE 0' "$OUT/xid-thrower.log" || cant "the kernel reported no error, see xid-thrower.log"
say "faulted; recording 90 more seconds"
sleep 90
stop_recording
curl --silent --max-time 20 "$URL" | grep -E '^DCGM_FI_DEV_XID_ERRORS?' >"$OUT/exporter-xid.txt" || true
{ dmesg 2>/dev/null || true; } | grep 'NVRM: Xid' | tail -5 >"$OUT/kernel-xid.txt" || true
say "exporter: $(head -c 600 "$OUT/exporter-xid.txt")"
say "kernel: $(cat "$OUT/kernel-xid.txt")"

"$GPUWARDEN" anomaly --in "$REC" --idle-after 2m --format json >"$OUT/findings.json" || cant "gpuwarden anomaly failed"
python3 -I - "$OUT/findings.json" "$NS" <<'PY'
import json, sys
report, ns = json.load(open(sys.argv[1])), sys.argv[2]
mine = [f for f in report["findings"] if f.get("namespace") == ns]
idle = [f for f in mine if f["id"] == "ANM-008" and f.get("pod") == "idle-holder"]
faults = [f for f in report["findings"] if f["id"] == "ANM-009"]
for f in idle + faults:
    print(f["severity"], f["id"], f.get("pod"), f.get("subject", ""), "|", f["reason"])
for n in report.get("notes", []):
    print("note:", n)
bad = []
if not idle:
    bad.append("ANM-008 does not name idle-holder")
named = sorted({f.get("pod", "(no pod)") for f in faults})
if named != ["xid-thrower"]:
    bad.append("ANM-009 names %s, not xid-thrower alone" % (named or "nothing"))
for b in bad:
    print("FAIL:", b)
if not bad:
    print("PASS: the idle pod and the faulting pod are named")
sys.exit(1 if bad else 0)
PY
