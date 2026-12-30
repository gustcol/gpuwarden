# shellcheck shell=bash
# shellcheck disable=SC2034,SC2317,SC2329  # read and called by shared-usage.sh, which sources this
# Stand-ins for shared-usage.sh on a one node kind cluster: what the GPU, the
# GPU Operator, the device plugin and dcgm-exporter would do.
# shared-usage-kind.sh sets the cluster up. A PASS with this file shows that the
# script works, and nothing about a GPU. The numbers are made up.
#
# FAKE_BROKEN=vgpu or mps: that setting has no effect, and it must fail.
KUBE_CONTEXT="kind-${KIND_NODE%-control-plane}" # the cluster of this dry run
LOAD_IMAGE="$IMAGE_BUSYBOX"
LOAD_CMD='echo READY && exec sleep 3600'

step_preflight() { pass "stand-in: no GPU"; }
step_prereqs() { pass "stand-in"; }
step_driver() { pass "stand-in"; }
step_fetch() { pass "stand-in"; }
step_toolkit() { pass "stand-in"; }
step_k3s() { pass "stand-in: a kind cluster"; }
step_images() { pass "stand-in"; }
step_gpu_operator() { pass "stand-in"; }

agent_import() { docker exec -i "$KIND_NODE" ctr -n k8s.io images import - <"$1"; }
make_busy() { kc -n "$1" annotate pod "$2" gpw-lab/busy=true --overwrite >/dev/null; }

# What the device plugin would label and advertise.
eval "$(declare -f sharing_apply | sed '1s/^sharing_apply/real_sharing_apply/')"
sharing_apply() {
  local strategy=time-slicing
  [ "$1" != mps ] || strategy=mps
  real_sharing_apply "$1"
  kc label node "$KIND_NODE" "nvidia.com/gpu.replicas=$REPLICAS" "nvidia.com/gpu.sharing-strategy=$strategy" --overwrite >/dev/null
  kc patch node "$KIND_NODE" --subresource=status --type=merge \
    -p "{\"status\":{\"capacity\":{\"nvidia.com/gpu\":\"$REPLICAS\"},\"allocatable\":{\"nvidia.com/gpu\":\"$REPLICAS\"}}}" >/dev/null
}

# What the operator would do to the exporter's DaemonSet.
eval "$(declare -f exporter_apply | sed '1s/^exporter_apply/real_exporter_apply/')"
exporter_apply() {
  local env='{"name":"DCGM_EXPORTER_INTERVAL","value":"5000"}'
  real_exporter_apply "$1" "$2"
  [ "$EXPORTER_APP" != gpw-uid ] || return 0 # set-uid has no DaemonSet
  if [ "$1" = true ] && [ "${FAKE_BROKEN:-}" != vgpu ]; then env="$env,{\"name\":\"KUBERNETES_VIRTUAL_GPUS\",\"value\":\"true\"}"; fi
  kc -n "$GPU_NS" patch ds nvidia-dcgm-exporter --type json -p "[
    {\"op\":\"add\",\"path\":\"/spec/template/spec/containers/0/env\",\"value\":[$env]},
    {\"op\":\"add\",\"path\":\"/spec/template/spec/hostPID\",\"value\":$2}]" >/dev/null
  kc -n "$GPU_NS" rollout status ds/nvidia-dcgm-exporter --timeout=120s
}

# The operator brings its exporter back when the policy has it on again.
eval "$(declare -f policy_restore | sed '1s/^policy_restore/real_policy_restore/')"
policy_restore() {
  real_policy_restore
  [ -n "$(exporter_before)" ] || return 0
  kc -n "$GPU_NS" delete daemonset nvidia-dcgm-exporter --ignore-not-found --wait=true
  kc create -f "$FAKE_EXPORTER_DS"
}

# nvidia-smi, from the pods that are there.
sample_smi() {
  local n=100 ns name uid busy
  printf '# gpu         pid   type     sm    mem    enc    dec    jpg    ofa     fb   ccpm    command \n# Idx           #    C/G      %%      %%      %%      %%      %%      %%     MB     MB    name \n' >"$1.pmon"
  echo "pid, process_name, used_gpu_memory [MiB]" >"$1.apps"
  : >"$1.pids"
  while read -r ns name uid busy; do
    n=$((n + 1))
    printf '    0        %d     C     %d      -      -      -      -      -    300      0    shared-load\n' "$n" "$([ "$busy" = true ] && echo 45 || echo 0)" >>"$1.pmon"
    echo "$n, /tmp/shared-load, 300 MiB" >>"$1.apps"
    printf '%d\t%s/%s\n' "$n" "$ns" "$name" >>"$1.pids"
  done < <(kc get pods -A -l gpw-lab/load=true -o 'jsonpath={range .items[*]}{.metadata.namespace} {.metadata.name} {.metadata.uid} {.metadata.annotations.gpw-lab/busy}{"\n"}{end}')
  : >"$1.smi"
  if [ "$(node_label nvidia.com/gpu.sharing-strategy)" = mps ] && [ "${FAKE_BROKEN:-}" != mps ]; then
    echo "99, nvidia-cuda-mps-server, 30 MiB" >>"$1.apps"
  fi
  echo "utilization.gpu [%], memory.used [MiB]" >"$1.gpu"
}

# set-uid: a stand-in pod with the same variables, in the place of the one that
# needs the exporter's image and a GPU.
uid_exporter_apply() {
  uid_exporter_delete
  kc -n "$GPU_NS" delete daemonset nvidia-dcgm-exporter --ignore-not-found --wait=true
  until_ok 180 no_operator_exporter || fail "SETTING NOT IN EFFECT: the operator's exporter is still there"
  kc apply -f - <<YAML
apiVersion: v1
kind: Service
metadata: {name: gpw-uid, namespace: $GPU_NS, labels: {gpw-lab: shared-usage}}
spec: {selector: {app: gpw-uid}, ports: [{port: 9400}]}
---
apiVersion: v1
kind: Pod
metadata: {name: gpw-uid, namespace: $GPU_NS, labels: {app: gpw-uid, gpw-lab: shared-usage}}
spec:
  hostPID: $1
  terminationGracePeriodSeconds: 1
  containers:
    - name: exporter
      image: $IMAGE_BUSYBOX
      command: [sh, -c, "mkdir -p /tmp/www && touch /tmp/www/metrics && exec httpd -f -p 9400 -h /tmp/www"]
      env:
        - {name: KUBERNETES_VIRTUAL_GPUS, value: "true"}
        - {name: DCGM_EXPORTER_KUBERNETES_ENABLE_POD_UID, value: "true"}
      ports: [{containerPort: 9400}]
YAML
  kc -n "$GPU_NS" wait --for=condition=Ready pod/gpw-uid --timeout=120s
}
