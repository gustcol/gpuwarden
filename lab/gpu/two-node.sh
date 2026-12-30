#!/usr/bin/env bash
# shellcheck disable=SC2329,SC2034  # steps are called by name; lib.sh reads the variables
# Two GPU VMs: a k3s cluster over WireGuard with only SSH open from outside,
# the GPU Operator, a bad and a good example for each GPU rule with a live scan,
# and the agent on both nodes compared with jobs that ran. See
# docs/GPU-LAB.md#two-nodes.
#
# Run as root on the first VM, which must reach the second one over SSH:
#   sudo env LAB_PEER=root@SECOND_VM lab/gpu/two-node.sh --deadline 4h
#
# LAB_CLUSTER_KUBECONFIG=FILE skips the VM steps and uses that cluster, for a
# trial. It must be a kind cluster: the steps install and delete, so any other
# cluster is refused. LAB_FAKE=FILE is then sourced to stand in for what needs a
# GPU.
set -euo pipefail
SESSION=two-node
SESSION_TITLE="Two GPU nodes: GPU rules and the agent"
SESSION_SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
# shellcheck source=lib.sh
. "$(dirname "$SESSION_SCRIPT")/lib.sh"
# shellcheck source=common.sh
. "$KIT_DIR/common.sh"
# shellcheck source=gpu.sh
. "$KIT_DIR/gpu.sh"
# shellcheck source=k8s.sh
. "$KIT_DIR/k8s.sh"
# step_k3s of k8s.sh installs the server; this session has a k3s step of its own.
eval "$(declare -f step_k3s | sed '1s/^step_k3s/step_k3s_server/')"
# shellcheck source=two-node-rules.sh
. "$KIT_DIR/two-node-rules.sh"
# shellcheck source=two-node-agent.sh
. "$KIT_DIR/two-node-agent.sh"

EXTERNAL="${LAB_CLUSTER_KUBECONFIG:-}"
[ -z "$EXTERNAL" ] || KUBE="$EXTERNAL"
N1="${LAB_N1:-gpw-node1}"
N2="${LAB_N2:-gpw-node2}"
PEER_KIT="${PEER_KIT:-/opt/gpuwarden-kit}"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=accept-new -o ControlPath=none)

# Every call names the kubeconfig and the context.
ctx() {
  [ -s "$KUBE" ] || cant "no kubeconfig at $KUBE: run the k3s step first"
  kubectl --kubeconfig "$KUBE" config current-context
}
kc() {
  local c
  c="$(ctx)" || exit "$E_CANT"
  kubectl --kubeconfig "$KUBE" --context "$c" --request-timeout=60s "$@"
}
helm_lab() {
  local c
  c="$(ctx)" || exit "$E_CANT"
  "$BIN/helm" --kubeconfig "$KUBE" --kube-context "$c" "$@"
}

# --- the second node ---
# shellcheck disable=SC2029  # the command is built here on purpose
peer() { ssh "${SSH_OPTS[@]}" "${LAB_PEER:?set LAB_PEER=user@host}" "$@"; }
peer_sudo() { case "${LAB_PEER%%@*}" in root) ;; *) printf 'sudo -n ' ;; esac; }
# peer_node PART ARGS...: node.sh on the second VM.
peer_node() {
  peer "$(peer_sudo)env WG_USERSPACE=${WG_USERSPACE:-0} GPU_CDI=${GPU_CDI:-1} LAB_HOME=$LAB_HOME $PEER_KIT/lab/gpu/node.sh $(printf '%q ' "$@")"
}
here_node() { bash "$KIT_DIR/node.sh" "$@"; }
# both PART ARGS...: on both VMs side by side.
both() {
  local a b bad=0
  here_node "$@" >"$STEP_DIR/$1-node1.log" 2>&1 & a=$!
  peer_node "$@" >"$STEP_DIR/$1-node2.log" 2>&1 & b=$!
  wait "$a" || { bad=1; note "$1 failed on $N1: $(tail -n 3 "$STEP_DIR/$1-node1.log" | tr '\n' ' ')"; }
  wait "$b" || { bad=1; note "$1 failed on $N2: $(tail -n 3 "$STEP_DIR/$1-node2.log" | tr '\n' ' ')"; }
  return "$bad"
}
peer_env() { sed -n "s/^$1=//p" "$RESULTS/peer.env"; }
vm_only() { [ -z "$EXTERNAL" ] || cant "not run: LAB_CLUSTER_KUBECONFIG is set, there is no VM to set up"; }

step_preflight() {
  local info conn
  if [ -n "$EXTERNAL" ]; then
    for c in kubectl python3 ssh; do have "$c" || [ "$c" = ssh ] || pf_bad "missing tool: $c"; done
    [ -s "$KUBE" ] || pf_bad "$KUBE is empty or missing"
    pf_done
  fi
  pf_base 60
  pf_gpu
  if [ -f /proc/meminfo ]; then note "$(awk '/^MemTotal:/ {printf "%d GiB of memory", $2/1024/1024}' /proc/meminfo)"; fi
  if [ ! -f "$LAB_HOME/k3s-installed" ] && { have k3s || have kubelet; }; then pf_bad "Kubernetes is already on this machine"; fi
  [ -n "${LAB_PEER:-}" ] || fail "set LAB_PEER=user@host of the second VM"
  have ssh || fail "no ssh client"
  # SSH_CONNECTION on the other side: client address, port, server address, port.
  # shellcheck disable=SC2016  # expanded on the second VM
  conn="$(peer 'echo "$SSH_CONNECTION"')" || fail "cannot SSH to $LAB_PEER: forward your agent (ssh -A) or add a key of this VM there"
  read -r self_ip _ <<<"$conn"
  # The address this VM reaches the other one by, which may be NATed there.
  peer_ip="$(getent ahostsv4 "${LAB_PEER#*@}" | awk 'NR == 1 {print $1}')"
  [ -n "${self_ip:-}" ] && [ -n "$peer_ip" ] || fail "cannot tell the addresses of the two VMs"
  [ "$self_ip" != "$peer_ip" ] || fail "LAB_PEER is this machine"
  printf 'SELF_IP=%s\nPEER_IP=%s\n' "$self_ip" "$peer_ip" >"$RESULTS/peer.env"
  info="$(peer 'sed -n "s/^VERSION_ID=//p" /etc/os-release; uname -m; nvidia-smi -L 2>/dev/null | head -n 1 || true; command -v k3s || true')"
  note "second VM: $(tr '\n' ' ' <<<"$info")"
  grep -q '22.04\|24.04' <<<"$info" || pf_bad "the second VM is not Ubuntu 22.04 or 24.04"
  grep -q x86_64 <<<"$info" || pf_bad "the second VM is not x86_64"
  grep -q '^GPU ' <<<"$info" || note "the second VM shows no GPU with nvidia-smi yet: the driver step installs one"
  ! grep -q '/k3s$' <<<"$info" || [ -f "$LAB_HOME/k3s-installed" ] || pf_bad "Kubernetes is already on the second VM"
  peer "$(peer_sudo)true" || pf_bad "no root on the second VM"
  [ "${LAB_PREFLIGHT_NO_REACH:-0}" = 1 ] || pf_reach https://github.com https://get.helm.sh https://helm.ngc.nvidia.com/nvidia/index.yaml https://nvcr.io/v2/
  pf_done
}

step_kit_peer() {
  vm_only
  tar -C "$REPO_ROOT" --exclude=results --exclude=__pycache__ -cz lab/gpu |
    peer "$(peer_sudo)sh -c 'mkdir -p $PEER_KIT $LAB_HOME && tar -xz --no-same-owner -C $PEER_KIT'" || fail "could not copy the kit"
  peer_node info | tee "$STEP_DIR/info.txt" || fail "node.sh does not run on the second VM"
  ! grep -q '^kubernetes=foreign' "$STEP_DIR/info.txt" || fail "Kubernetes is already on the second VM"
  pass "the kit is on the second VM"
}
step_prereqs() { vm_only; both prereqs || fail "packages did not install"; pass; }
step_driver() { vm_only; both driver || cant "no working driver on both VMs: see the logs; the kit never reboots"; pass; }

step_fetch() {
  vm_only
  local pids=() a
  both fetch & pids+=($!)
  for a in "$HELM_URL $HELM_SHA helm.tar.gz" "$GPU_OPERATOR_URL $GPU_OPERATOR_SHA gpu-operator.tgz" \
    "$KUEUE_URL $KUEUE_SHA kueue.yaml" "$VOLCANO_URL $VOLCANO_SHA volcano.yaml" \
    "$DRA_DRIVER_URL $DRA_DRIVER_SHA dra-driver.tgz" "$HAMI_URL $HAMI_SHA hami.tgz"; do
    # shellcheck disable=SC2086  # three words
    set -- $a
    fetch "$1" "$2" "$DL/$3" & pids+=($!)
  done
  wait_all "${pids[@]}" || fail "a download failed or had the wrong checksum"
  pass "downloads on both VMs, checksums match"
}

step_toolkit() { vm_only; both toolkit || fail "the NVIDIA container toolkit did not install"; pass; }

# The tunnel first, then the firewall, which takes itself away again unless a
# new SSH connection still works.
step_network() {
  vm_only
  local self peer_ip k1 k2
  self="$(peer_env SELF_IP)"
  peer_ip="$(peer_env PEER_IP)"
  k1="$(here_node wg-key)" || fail "no WireGuard key on $N1"
  k2="$(peer_node wg-key)" || fail "no WireGuard key on $N2"
  here_node wg-up 10.231.0.1 "$k2" "$peer_ip" || fail "the tunnel did not come up on $N1"
  peer_node wg-up 10.231.0.2 "$k1" "$self" || fail "the tunnel did not come up on $N2"
  until_ok 30 ping -c 1 -W 2 10.231.0.2 || fail "no ping through the tunnel (is UDP $(printf '%s' "${WG_PORT:-51820}") open between the VMs?)"

  peer_node firewall "$self" || fail "the firewall did not load on $N2"
  peer true || fail "SSH to $N2 stopped working; its rules go away on their own in ${FW_REVERT_S:-180}s"
  peer_node firewall-keep >"$STEP_DIR/nft-node2.txt" || fail "could not keep the rules on $N2"

  here_node firewall "$peer_ip" || fail "the firewall did not load on $N1"
  peer "timeout 10 bash -c '</dev/tcp/$self/${SSH_PORT:-22}'" || fail "SSH on $N1 is not reachable; its rules go away on their own"
  here_node firewall-keep >"$STEP_DIR/nft-node1.txt" || fail "could not keep the rules on $N1"
  until_ok 30 ping -c 1 -W 2 10.231.0.2 || fail "the firewall broke the tunnel"
  pass "tunnel up, only SSH (and the tunnel from the other node) open from outside"
}

# 0 when nothing answers on a public address and port.
closed() { ! timeout 6 bash -c "</dev/tcp/$1/$2" 2>/dev/null; }

step_k3s() {
  vm_only
  local token self peer_ip port open=""
  here_node k3s-config 10.231.0.1 "$N1"
  (step_k3s_server) || fail "the k3s server did not start"
  rm -f "$STEP_DIR/passed"
  token="$(cat /var/lib/rancher/k3s/server/node-token)" || fail "no join token"
  printf '%s\n' "$token" | peer_node k3s-agent 10.231.0.1 10.231.0.2 "$N2" >"$STEP_DIR/agent-node2.log" 2>&1 || fail "the k3s agent did not install: see agent-node2.log"
  until_ok 240 kc wait --for=condition=Ready "node/$N1" "node/$N2" --timeout=10s || fail "the two nodes did not become Ready"
  kc get nodes -o wide | tee "$STEP_DIR/nodes.txt"
  self="$(peer_env SELF_IP)"
  peer_ip="$(peer_env PEER_IP)"
  for port in 6443 10250; do
    closed "$peer_ip" "$port" || open="$open $N2:$port"
    peer "! timeout 6 bash -c '</dev/tcp/$self/$port' 2>/dev/null" || open="$open $N1:$port"
  done
  [ -z "$open" ] || fail "open from outside:$open"
  pass "k3s $K3S_VERSION on two nodes over the tunnel; 6443 and 10250 closed from outside"
}

images_both() { both pull; }
step_images() { vm_only; images_both || fail "an image could not be pulled"; pass; }

gpus_on() { kc get node "$1" -o json | python3 -I -c 'import json,sys
print(json.load(sys.stdin)["status"].get("allocatable", {}).get(sys.argv[1], "0"))' "${2:-nvidia.com/gpu}"; }
label_of() { kc get node "$1" -o json | python3 -I -c 'import json,sys
print(json.load(sys.stdin)["metadata"]["labels"].get(sys.argv[1], ""))' "$2"; }
both_have_gpu() { [ "$(gpus_on "$N1")" -ge 1 ] && [ "$(gpus_on "$N2")" -ge 1 ]; }

smoke_on() { # NODE
  kc delete pod "gpw-smoke-$1" -n default --ignore-not-found --wait=true
  kc apply -f - <<YAML
apiVersion: v1
kind: Pod
metadata: {name: gpw-smoke-$1, namespace: default}
spec:
  restartPolicy: Never
  nodeSelector: {kubernetes.io/hostname: $1}
  containers:
    - name: smoke
      image: $IMAGE_CUDA_PINNED
      command: ["nvidia-smi", "-L"]
      resources: {limits: {nvidia.com/gpu: "1"}}
YAML
  until_ok 180 pod_done default "gpw-smoke-$1" || true
  kc logs -n default "gpw-smoke-$1" >"$STEP_DIR/smoke-$1.log" 2>&1 || true
  cat "$STEP_DIR/smoke-$1.log"
  kc delete pod -n default "gpw-smoke-$1" --wait=true --timeout=60s || unconfirmed "pod default/gpw-smoke-$1 is not confirmed gone"
  grep -q '^GPU ' "$STEP_DIR/smoke-$1.log"
}
pod_done() {
  local phase
  phase="$(kc get pod -n "$1" "$2" -o 'jsonpath={.status.phase}')"
  [ "$phase" = Succeeded ] || [ "$phase" = Failed ]
}

operator_two() { # CDI
  run helm_lab upgrade --install gpu-operator "$DL/gpu-operator.tgz" -n "$GPU_NS" --create-namespace \
    --set driver.enabled=false --set toolkit.enabled=false --set "cdi.enabled=$1" \
    --set migManager.enabled=true --set dcgmExporter.service.internalTrafficPolicy=Local --wait --timeout 8m
}
step_gpu_operator() {
  vm_only
  local cdi=true
  mkdir -p "$BIN"
  tar -C "$BIN" --strip-components=1 -xzf "$DL/helm.tar.gz" linux-amd64/helm
  operator_two "$cdi" || note "helm did not report success; checking for GPUs anyway"
  until_ok 420 both_have_gpu || { kc -n "$GPU_NS" get pods -o wide || true; fail "not both nodes advertise nvidia.com/gpu"; }
  if ! { smoke_on "$N1" && smoke_on "$N2"; }; then
    note "with CDI a GPU pod got no GPU; trying with nvidia as the default runtime"
    cdi=false
    echo 'default-runtime: nvidia' >>/etc/rancher/k3s/config.yaml
    peer "$(peer_sudo)sh -c 'echo \"default-runtime: nvidia\" >>/etc/rancher/k3s/config.yaml && systemctl restart k3s-agent'"
    run systemctl restart k3s
    until_ok 180 kc wait --for=condition=Ready node --all --timeout=10s || fail "k3s did not come back"
    operator_two "$cdi" || true
    { until_ok 420 both_have_gpu && smoke_on "$N1" && smoke_on "$N2"; } || fail "a GPU pod gets no GPU either way"
  fi
  until_ok 300 kc -n "$GPU_NS" rollout status ds/nvidia-dcgm-exporter --timeout=10s || note "dcgm-exporter is not ready"
  kc -n "$GPU_NS" get pods -o wide
  pass "GPU Operator $GPU_OPERATOR_VERSION on both nodes, cdi.enabled=$cdi"
}

step_cluster() {
  local n
  for n in "$N1" "$N2"; do
    [ "$(gpus_on "$n")" -ge 1 ] || cant "node $n offers no nvidia.com/gpu"
  done
  kc get nodes -o wide
  kc get nodes -o json | python3 -I -c 'import json,sys
for n in json.load(sys.stdin)["items"]:
    l = n["metadata"]["labels"]
    print(n["metadata"]["name"], l.get("nvidia.com/gpu.product", "?"), "allocatable", n["status"]["allocatable"].get("nvidia.com/gpu"), "driver", l.get("nvidia.com/cuda.driver-version.full", "?"))' | tee "$STEP_DIR/nodes.txt"
  pass "$(tr '\n' ';' <"$STEP_DIR/nodes.txt")"
}

#    name          limit needs                  flag   title
step preflight       110 -                      gate   "both VMs are usable"
step kit-peer        120 preflight              -      "copy the kit to the second VM"
step prereqs         600 kit-peer               -      "distribution packages, both VMs"
step driver         1200 kit-peer               -      "NVIDIA driver (keeps the one that is there)"
step fetch           600 prereqs                -      "pinned downloads, both VMs"
step build           900 -                      -      "build gpuwarden, or take GPUWARDEN_BIN"
step toolkit         300 fetch                  -      "NVIDIA container toolkit, both VMs"
step network         300 prereqs                -      "WireGuard, and only SSH open from outside"
step k3s             900 fetch,network          -      "k3s, two nodes over the tunnel"
step images          900 k3s                    -      "CUDA and busybox images, both nodes"
step gpu-operator   1800 k3s,driver,toolkit     -      "GPU Operator and dcgm-exporter"
step cluster         120 -                      -      "two nodes with a GPU each"
step spec-rules      600 cluster,build          -      "rules judged from objects, one batch"
step node-share      420 cluster,build          -      "GPW-038 across the two nodes"
step metrics         300 cluster,build          -      "GPW-067 open and closed exporter"
step agent          1500 cluster,build          -      "agent on both nodes, idle and busy jobs"
step agent-match     180 build                  -      "agent records against the jobs, and anomaly"
step sharing        1200 cluster,build          -      "time slicing and MPS: GPW-035 036 037 048"
step mig-state       900 cluster,build          -      "GPW-049 with a layout that fails"
step mig             900 cluster,build          -      "GPW-057 on a node with MIG slices"
step two-schedulers  600 cluster,build          -      "GPW-081"
step kueue           600 cluster,build          -      "GPW-052 with Kueue"
step dra            1200 cluster,build          -      "DRA driver: GPW-050 051"
step toolkit-envvar  420 cluster,build          -      "GPW-046 on the ClusterPolicy"
step volcano         600 cluster,build          -      "extra: GPW-052 with Volcano"
step hami           1200 cluster,build          -      "extra: GPW-062 065 with HAMi installed"
step tally            60 -                      always "one line for every GPU rule"
step versions         60 -                      always "versions"
step sanitize        120 -                      always "copy without host names, addresses and ids"

# A trial installs and deletes in the cluster it is given, so only a throwaway
# one is taken. The nodes say what they are; a context name does not. A lookup
# that fails is a no.
kind_only() {
  local nodes name id n=0
  nodes="$(kc get nodes -o 'jsonpath={range .items[*]}{.metadata.name} {.spec.providerID}{"\n"}{end}')" ||
    die "cannot list the nodes of the LAB_CLUSTER_KUBECONFIG cluster, so nothing was changed"
  while read -r name id; do
    [ -n "$name" ] || continue
    n=$((n + 1))
    [[ $id == kind://* ]] ||
      die "node $name is not a kind node, and LAB_CLUSTER_KUBECONFIG only takes a kind cluster. Nothing was changed"
  done <<<"$nodes"
  [ "$n" -gt 0 ] || die "the LAB_CLUSTER_KUBECONFIG cluster shows no node, so nothing was changed"
}
# Every step runs as --run-step, so this is checked before each one, whatever
# else is on the line. Listing the steps needs no cluster.
[ "${1:-}" != --run-step ] || [ -z "$EXTERNAL" ] || kind_only

# For the hooks of a trial without a GPU, after everything above is defined.
if [ -n "${LAB_FAKE:-}" ]; then
  [ -n "$EXTERNAL" ] || die "LAB_FAKE only goes with LAB_CLUSTER_KUBECONFIG"
  # shellcheck source=/dev/null
  . "$LAB_FAKE"
fi

run_session "$@"
