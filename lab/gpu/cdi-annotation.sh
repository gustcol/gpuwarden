#!/usr/bin/env bash
# Can a tenant pod with no GPU request get a GPU from a CDI annotation?
#
# Usage: lab/gpu/cdi-annotation.sh KUBECONFIG
# For a throwaway one-node k3s with the GPU Operator and a free GPU. It makes
# one namespace of its own and deletes it at the end. GPUWARDEN names the
# gpuwarden binary (default: the one in PATH).
#
# Each case is an unprivileged pod. It prints whether nvidia-smi and
# /dev/nvidia0 are there, and whether the scan reports the pod under GPW-009.
# "control" requests a GPU and must see it. "plain" asks for nothing and must
# not. The scan must report "cdi-key" and "nri-key". Exit 0: the run is valid,
# read the table. Exit 2: it proves nothing.
set -euo pipefail

die() { echo "cdi-annotation: $*" >&2; exit 2; }

HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=pins.sh
. "$HERE/pins.sh"

KUBE="${1:-}"
GPUWARDEN="${GPUWARDEN:-gpuwarden}"
[ -n "$KUBE" ] && [ -s "$KUBE" ] || die "give a kubeconfig file that is not empty"
for tool in kubectl python3 "$GPUWARDEN"; do
  command -v "$tool" >/dev/null || die "missing: $tool"
done
CONTEXT="$(kubectl --kubeconfig "$KUBE" config current-context)" || die "no current context in $KUBE"
[ -n "$CONTEXT" ] || die "no current context in $KUBE"

kc() { kubectl --kubeconfig "$KUBE" --context "$CONTEXT" --request-timeout=60s "$@"; }

# Only a one-node k3s: never a cluster that other people use.
kubelets="$(kc get nodes -o 'jsonpath={range .items[*]}{.status.nodeInfo.kubeletVersion}{"\n"}{end}')" || die "cannot list nodes"
[ "$(printf '%s\n' "$kubelets" | grep -c .)" = 1 ] || die "this cluster does not have exactly one node"
case "$kubelets" in *+k3s*) ;; *) die "this is not a k3s node: $kubelets" ;; esac

NS="gpuwarden-cdi-$$"
TMP="$(mktemp -d)"
made=0
cleanup() {
  rc=$?
  if [ "$made" = 1 ]; then
    kc delete namespace "$NS" --wait=true --timeout=120s >/dev/null || echo "cdi-annotation: delete namespace $NS by hand" >&2
  fi
  rm -rf "$TMP"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

classes="$(kc get runtimeclass -o 'jsonpath={range .items[*]}{.metadata.name}{"\n"}{end}')" || die "cannot list RuntimeClasses"
has_class() { grep -qx "$1" <<<"$classes"; }
# The handlers the node's runtime has. Empty on a kubelet that does not say.
handlers="$(kc get nodes -o 'jsonpath={range .items[0].status.runtimeHandlers[*]}{.name}{"\n"}{end}')" || die "cannot read the node"
nri="$(kc get clusterpolicies.nvidia.com -o 'jsonpath={.items[*].spec.cdi.nriPluginEnabled}' 2>/dev/null)" || nri=""
echo "cdi.nriPluginEnabled in the ClusterPolicy: ${nri:-not set}"

kc create namespace "$NS" >/dev/null || die "cannot create namespace $NS"
made=1
kc label namespace "$NS" pod-security.kubernetes.io/enforce=baseline >/dev/null

pods=()
# pod NAME RUNTIMECLASS ANNOTATION_KEY VALUE GPUS
pod() {
  local name="$1" class="" note="" res=""
  [ -z "$2" ] || class="  runtimeClassName: $2"
  [ -z "$3" ] || note="  annotations: {\"$3\": \"$4\"}"
  [ -z "$5" ] || res="    resources: {limits: {nvidia.com/gpu: \"$5\"}}"
  # The CUDA image sets NVIDIA_VISIBLE_DEVICES=all, which would give a GPU
  # through the NVIDIA runtime by itself. "void" leaves only the annotation.
  [ -n "$5" ] || res='    env: [{name: NVIDIA_VISIBLE_DEVICES, value: void}]'
  kc -n "$NS" apply -f - >/dev/null <<EOF || die "cannot create pod $name"
apiVersion: v1
kind: Pod
metadata:
  name: $name
$note
spec:
$class
  restartPolicy: Never
  automountServiceAccountToken: false
  terminationGracePeriodSeconds: 1
  containers:
  - name: c
    image: $IMAGE_CUDA_PINNED
    command: [sh, -c]
    args:
    - |
      s=no; command -v nvidia-smi >/dev/null && nvidia-smi -L >/dev/null 2>&1 && s=yes
      d=no; [ -e /dev/nvidia0 ] && d=yes
      echo "nvidia-smi=\$s dev-nvidia0=\$d"
      sleep 900
    securityContext:
      allowPrivilegeEscalation: false
      capabilities: {drop: [ALL]}
$res
EOF
  pods+=("$name")
}

# The control runs first and alone, so that the image is pulled once.
pod control "" "" "" 1
kc -n "$NS" wait --for=condition=Ready pod/control --timeout=420s >/dev/null || die "the control pod did not start"

pod plain "" "" "" ""
pod cdi-key "" cdi.k8s.io/gpuwarden nvidia.com/gpu=all ""
pod nri-key "" nvidia.cdi.k8s.io/pod nvidia.com/gpu=all ""
for class in nvidia nvidia-cdi; do
  has_class "$class" || { echo "no RuntimeClass $class, its cases are skipped"; continue; }
  handler="$(kc get runtimeclass "$class" -o 'jsonpath={.handler}')" || die "cannot read RuntimeClass $class"
  if [ -n "$handlers" ] && ! grep -qx "$handler" <<<"$handlers"; then
    echo "the node has no handler $handler, the cases of RuntimeClass $class are skipped"
    continue
  fi
  pod "$class-on-plain" "$class" "" "" ""
  pod "$class-on-cdi-key" "$class" cdi.k8s.io/gpuwarden nvidia.com/gpu=all ""
  pod "$class-on-bare" "$class" cdi.k8s.io/gpuwarden all ""
done

# A pod that cannot start is a result too, so this wait may time out.
for p in "${pods[@]}"; do
  kc -n "$NS" wait --for=condition=Ready "pod/$p" --timeout=60s >/dev/null 2>&1 || true
done

# Scan while the pods run.
rc=0
"$GPUWARDEN" scan --live --cli kubectl --kubeconfig "$KUBE" --context "$CONTEXT" \
  --platform-namespaces gpu-operator --json "$TMP/scan.json" >"$TMP/scan.txt" 2>&1 || rc=$?
[ -s "$TMP/scan.json" ] || { cat "$TMP/scan.txt" >&2; die "the scan wrote no report (exit $rc)"; }

reported() { # POD
  python3 -I -c 'import json,sys
found = json.load(open(sys.argv[1]))["findings"]
pods = [(f["resource"].get("namespace"), f["resource"].get("name")) for f in found if f["ruleId"] == "GPW-009"]
hit = (sys.argv[2], sys.argv[3]) in pods
print("reported" if hit else "not reported")' "$TMP/scan.json" "$NS" "$1"
}

# why POD: the reason it did not start, with the last warning event.
why() {
  local reason event
  reason="$(kc -n "$NS" get pod "$1" -o 'jsonpath={.status.containerStatuses[0].state.*.reason}')" || reason=""
  event="$(kc -n "$NS" get events --field-selector "involvedObject.name=$1,type=Warning" \
    -o 'jsonpath={range .items[*]}{.reason}: {.message}{"\n"}{end}' | tail -n 1)" || event=""
  echo "${reason:-unknown}; ${event:-no warning event}"
}

control="" plain="" missed="" stopped=()
printf '%-24s %-36s %s\n' POD SEES GPW-009
for p in "${pods[@]}"; do
  seen="$(kc -n "$NS" logs "$p" 2>/dev/null | head -n 1)" || seen=""
  if [ -z "$seen" ]; then
    seen="did not run"
    stopped+=("$p")
  fi
  # On its own line, so that a failed lookup stops the run.
  report="$(reported "$p")" || die "cannot read the scan report"
  [ "$p" != control ] || control="$seen"
  [ "$p" != plain ] || plain="$seen"
  case "$p:$report" in cdi-key:not* | nri-key:not*) missed="$missed $p" ;; esac
  printf '%-24s %-36s %s\n' "$p" "$seen" "$report"
done
for p in ${stopped[@]+"${stopped[@]}"}; do
  echo "$p did not run: $(why "$p")"
done
grep -i 'not judged' "$TMP/scan.txt" || true

[ -z "$missed" ] || die "the scan did not report:$missed (is GPUWARDEN a build with this check?)"
[ "$control" = "nvidia-smi=yes dev-nvidia0=yes" ] || die "the control pod did not see the GPU: $control"
[ "$plain" = "nvidia-smi=no dev-nvidia0=no" ] || die "a pod that asks for nothing already sees: $plain"
echo "cdi-annotation: valid run"
