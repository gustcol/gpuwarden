#!/usr/bin/env bash
# Runs gpuwarden verify b7 on a shared GPU, with time slicing and with MPS, and
# puts the device plugin config back. For a one node k3s with the GPU Operator
# and a GPU that nothing else uses: b7 makes invalid memory accesses on it.
#
#   lab/gpu/shared-gpu.sh KUBECONFIG [OUTPUT_FOLDER]
#
# GPUWARDEN=<file> names the binary. Without it the script builds one with go.
# Takes about 10 minutes once the CUDA image is on the node.
# Exit: 0 both sharing modes gave PASS or LEAK, 4 one did not, 2 refused.
set -euo pipefail

die() { echo "error: $*" >&2; exit 2; }
say() { printf '\n== %s\n' "$*"; }

KUBE="${1:-}"
[ -n "$KUBE" ] && [ -s "$KUBE" ] || die "usage: shared-gpu.sh KUBECONFIG [OUTPUT_FOLDER]; the kubeconfig must not be empty"
KIT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$KIT_DIR/../.." && pwd)"
# shellcheck source=pins.sh
. "$KIT_DIR/pins.sh"
OUT="${2:-$(mktemp -d)}"
mkdir -p "$OUT"
GPU_NS=gpu-operator
CM=gpw-shared-gpu
REPLICAS=4
POLICY=clusterpolicies.nvidia.com/cluster-policy

for tool in kubectl timeout python3; do command -v "$tool" >/dev/null || die "missing tool: $tool"; done
CONTEXT="$(kubectl --kubeconfig "$KUBE" config current-context)" || die "no current context in $KUBE"
[ -n "$CONTEXT" ] || die "no current context in $KUBE"
SERVER="$(kubectl --kubeconfig "$KUBE" --context "$CONTEXT" config view --minify -o 'jsonpath={.clusters[0].cluster.server}')"
[ -n "$SERVER" ] || die "no server in $KUBE"
kc() { kubectl --kubeconfig "$KUBE" --context "$CONTEXT" --request-timeout=60s "$@"; }

NODES="$(kc get nodes -o 'jsonpath={.items[*].metadata.name}')" || die "cannot reach $SERVER"
[ "$(wc -w <<<"$NODES")" = 1 ] || die "this is for a one node cluster, $SERVER has: $NODES"
NODE="$NODES"
node_label() { kc get node "$NODE" -o json | python3 -I -c 'import json,sys
print(json.load(sys.stdin)["metadata"]["labels"].get(sys.argv[1], ""))' "$1"; }
allocatable() { kc get node "$NODE" -o json | python3 -I -c 'import json,sys
print(json.load(sys.stdin)["status"].get("allocatable", {}).get("nvidia.com/gpu", "0"))'; }
# Pods that hold a GPU and have not finished.
gpu_pods() { kc get pods -A -o json | python3 -I -c 'import json,sys
for p in json.load(sys.stdin)["items"]:
    if p["status"].get("phase") in ("Succeeded", "Failed"): continue
    s = p["spec"]
    if s.get("resourceClaims") or any(k.startswith("nvidia.com/") for c in s.get("containers", []) + s.get("initContainers", []) for k in c.get("resources", {}).get("limits", {})):
        print(p["metadata"]["namespace"] + "/" + p["metadata"]["name"])'; }

echo "cluster: $SERVER (context $CONTEXT), node $NODE"
kc get "$POLICY" >/dev/null || die "no GPU Operator cluster-policy on this cluster"
[ "$(allocatable)" -ge 1 ] || die "no allocatable nvidia.com/gpu"
[ "$(node_label nvidia.com/gpu.count)" = 1 ] || die "needs a node with exactly one GPU (nvidia.com/gpu.count)"
[ "$(node_label nvidia.com/mig.strategy)" != mixed ] || die "turn MIG off first"
busy="$(gpu_pods)"
[ -z "$busy" ] || die "these pods hold a GPU: $busy"

if [ -z "${GPUWARDEN:-}" ]; then
  command -v go >/dev/null || die "set GPUWARDEN=<binary>, or install go"
  GPUWARDEN="$OUT/gpuwarden"
  (cd "$REPO_ROOT" && CGO_ENABLED=0 timeout 600 go build -buildvcs=false -o "$GPUWARDEN" ./cmd/gpuwarden)
fi
{ "$GPUWARDEN" verify -h 2>&1 || true; } | grep -w -- '--allow-fault' >/dev/null || die "$GPUWARDEN has no verify b7"

# The device plugin config as it is now, to put back.
OLD="$(kc get "$POLICY" -o json | python3 -I -c 'import json,sys
c = json.load(sys.stdin)["spec"].get("devicePlugin", {}).get("config")
print("" if c is None else json.dumps(c))')"
# A merge patch with null removes the config and can be applied twice. An old
# config is put back whole, so that no key of ours stays in it.
if [ -z "$OLD" ]; then
  PATCH_TYPE=merge BEFORE='{"spec":{"devicePlugin":{"config":null}}}'
else
  PATCH_TYPE=json BEFORE="[{\"op\":\"add\",\"path\":\"/spec/devicePlugin/config\",\"value\":$OLD}]"
fi
printf '%s %s\n' "$PATCH_TYPE" "$BEFORE" >"$OUT/config-restore.json"
# A failed lookup must not read as "not there": cleanup deletes what was not.
exists() { kc get namespace "$1" --ignore-not-found -o name; }
lab_ns="$(exists gpuwarden-e4)" || die "cannot tell whether namespace gpuwarden-e4 exists"
tenant_a="$(exists tenant-a)" || die "cannot tell whether namespace tenant-a exists"
tenant_b="$(exists tenant-b)" || die "cannot tell whether namespace tenant-b exists"
if [ -n "$tenant_a$tenant_b" ] && { [ -z "$tenant_a" ] || [ -z "$tenant_b" ]; }; then
  die "only one of tenant-a and tenant-b exists: remove it, or apply lab/e2-tenants.yaml yourself"
fi
PROBE_PID=""
# The run ids of this run's probes, from what they logged.
run_ids() { cat "$OUT"/time-slicing.txt "$OUT"/mps.txt "$OUT"/mps-multiuser.txt 2>/dev/null |
  grep -oE 'sv-b7-[a-z0-9-]+-[0-9a-f]{6}' | sed 's/.*-//' | sort -u; }
CHANGED=0

# A Ctrl-C or a closed terminal often takes the output with it, for example the
# tee it was piped into. So cleanup writes to a file, restores the config before
# anything else, and no signal or failed command stops it.
cleanup() {
  local rc=$?
  trap '' HUP INT TERM PIPE
  trap - EXIT
  set +e
  exec 3>&1 4>&2 >>"$OUT/cleanup.log" 2>&1
  say "cleanup"
  # The probe runs in a group of its own, which a Ctrl-C does not reach.
  [ -z "$PROBE_PID" ] || kill -TERM "$PROBE_PID"
  if [ "$CHANGED" = 1 ]; then
    if restore; then
      kc -n "$GPU_NS" delete configmap "$CM" --ignore-not-found
    else
      echo "warning: could not put the config back; $OUT/config-restore.json has the patch for $POLICY"
      rc=2
    fi
  fi
  [ -z "$PROBE_PID" ] || wait "$PROBE_PID"
  local ns id ids
  ids="$(run_ids)"
  for id in $ids; do
    for ns in tenant-a tenant-b gpuwarden-e4; do
      kc delete pod -n "$ns" -l "gpuwarden.brainiacs/verify-run=$id" --ignore-not-found --wait=false
    done
  done
  if [ -z "$lab_ns" ] && [ -n "$ids" ]; then kc delete namespace gpuwarden-e4 --ignore-not-found --wait=false; fi
  if [ "$CHANGED" = 1 ]; then
    wait_for 300 not_shared || echo "warning: the node still advertises $(allocatable) nvidia.com/gpu"
  fi
  echo "output in $OUT"
  cat "$OUT/cleanup.log" 2>/dev/null >&3
  exit "$rc"
}
restore() {
  local try
  for try in 1 2 3; do
    kc patch "$POLICY" --type "$PATCH_TYPE" -p "$BEFORE" && return 0
    echo "restore attempt $try failed"
    sleep 5
  done
  return 1
}
wait_for() { # SECONDS COMMAND...
  local end=$((SECONDS + $1))
  shift
  until "$@"; do
    [ "$SECONDS" -lt "$end" ] || return 1
    sleep 5
  done
}
not_shared() { [ "$(allocatable)" = 1 ]; }
shared() { [ "$(allocatable)" = "$REPLICAS" ] && [ "$(node_label nvidia.com/gpu.sharing-strategy)" = "$1" ]; }
# After a config change the node keeps the old count for a moment, and drops to
# 0 while the plugin restarts. So the new state has to hold for 40 seconds.
steady() { # SECONDS SHARING_STRATEGY
  local end=$((SECONDS + $1)) since=-1
  while [ "$SECONDS" -lt "$end" ]; do
    if shared "$2"; then
      [ "$since" -ge 0 ] || since=$SECONDS
      [ $((SECONDS - since)) -lt "${STEADY_SECONDS:-40}" ] || return 0
    else
      since=-1
    fi
    sleep 5
  done
  return 1
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 141' PIPE
trap 'exit 143' TERM

share() { # KEY(timeSlicing|mps) LABEL(time-slicing|mps)
  CHANGED=1
  kc apply -f - <<YAML
apiVersion: v1
kind: ConfigMap
metadata: {name: $CM, namespace: $GPU_NS}
data:
  $1: |-
    version: v1
    flags: {migStrategy: none}
    sharing:
      $1:
        resources:
          - {name: nvidia.com/gpu, replicas: $REPLICAS}
YAML
  kc patch "$POLICY" --type merge -p "{\"spec\":{\"devicePlugin\":{\"config\":{\"name\":\"$CM\",\"default\":\"$1\"}}}}"
  steady 400 "$2" || { echo "the node did not advertise $REPLICAS $2 replicas"; return 1; }
}

RESULT=0
probe() { # NAME
  local rc=0
  say "verify b7, $1"
  # In the background and waited for, so that a signal reaches the traps at
  # once. timeout passes the TERM of cleanup on to the probe.
  timeout --kill-after=60 1200 "$GPUWARDEN" verify b7 --allow-fault --cap-mib 4096 --cli kubectl \
    --kubeconfig "$KUBE" --context "$CONTEXT" --node "$NODE" --image-cuda "$IMAGE_CUDA_PINNED" \
    --json "$OUT/$1.json" >"$OUT/$1.txt" 2>&1 &
  PROBE_PID=$!
  wait "$PROBE_PID" || rc=$?
  PROBE_PID=""
  cat "$OUT/$1.txt"
  echo "exit $rc" | tee -a "$OUT/$1.txt"
  case "$rc" in 0 | 1) ;; *) RESULT=4 ;; esac
}

if [ -z "$tenant_a" ]; then
  kc apply -f "$REPO_ROOT/lab/e2-tenants.yaml"
else
  echo "warning: tenant-a and tenant-b exist already. They are used as they are: lab/e2-tenants.yaml, with its quota, is not applied"
fi

say "time slicing"
if share timeSlicing time-slicing; then probe time-slicing; else RESULT=4; fi

say "MPS"
if share mps mps && kc -n "$GPU_NS" rollout status ds/nvidia-device-plugin-mps-control-daemon --timeout=300s; then
  probe mps

  # The device plugin starts the control daemon without -multiuser-server and
  # has no setting for it (v0.20.2), so restart the daemon by hand. The memory
  # and thread limits the plugin had set are lost with the old daemon.
  say "MPS with -multiuser-server"
  pod="$(kc -n "$GPU_NS" get pods -l app=nvidia-device-plugin-mps-control-daemon -o 'jsonpath={.items[0].metadata.name}')"
  # shellcheck disable=SC2016  # expanded in the pod
  if [ -n "$pod" ] && timeout 120 kubectl --kubeconfig "$KUBE" --context "$CONTEXT" -n "$GPU_NS" \
    exec "$pod" -c mps-control-daemon-ctr -- sh -c '
      set -e
      export CUDA_MPS_PIPE_DIRECTORY=/mps/nvidia.com/gpu/pipe CUDA_MPS_LOG_DIRECTORY=/mps/nvidia.com/gpu/log
      echo quit | nvidia-cuda-mps-control
      nvidia-cuda-mps-control -d -multiuser-server >/dev/null 2>&1'; then
    had="$RESULT"
    probe mps-multiuser
    # An extra run: it does not change the outcome of the two above.
    RESULT="$had"
    grep -q '"mpsMode": "multi-user"' "$OUT/mps-multiuser.json" || echo "warning: b7 did not report multi-user mode"
    kc -n "$GPU_NS" delete pod "$pod" --wait=false || true
  else
    echo "could not restart the control daemon in multi-user mode, skipped"
  fi
else
  RESULT=4
fi

say "summary"
grep -H '^B7 ' "$OUT"/*.txt || true
exit "$RESULT"
