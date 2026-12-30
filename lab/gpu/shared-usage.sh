#!/usr/bin/env bash
# shellcheck disable=SC2317,SC2329,SC2034  # steps are called by name; lib.sh reads the variables
# Who is named for a shared GPU: two pods on one A100, five exporter settings,
# 5 minutes of load each. For every setting it keeps the raw dcgm-exporter metrics, the
# agent's records, nvidia-smi pmon and what correlate says. See
# docs/GPU-LAB.md#shared-gpu-usage.
#
#   sudo GPUWARDEN_BIN=/path/gpuwarden GPUWARDEN_SHA256=<sum> \
#     lab/gpu/shared-usage.sh --deadline 90m
#
# Only on a lab machine of your own: three of the settings give the exporter
# the host's PID namespace. (--help for the other options.)
set -euo pipefail
SESSION=shared-usage
SESSION_TITLE="Shared GPU: which pod is named, and what is written for it"
SESSION_SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
# shellcheck source=lib.sh
. "$(dirname "$SESSION_SCRIPT")/lib.sh"
# shellcheck source=common.sh
. "$KIT_DIR/common.sh"
# shellcheck source=gpu.sh
. "$KIT_DIR/gpu.sh"
# shellcheck source=k8s.sh
. "$KIT_DIR/k8s.sh"

# k3s names the context in its file "default". Every call names it, and none is
# made when the file is on another context or points at another machine.
KUBE_CONTEXT=default
own_cluster() {
  local now server
  [ -f "$KUBE" ] || cant "no kubeconfig at $KUBE: run the k3s step first"
  now="$(kubectl --kubeconfig "$KUBE" config current-context)" || now=""
  server="$(kubectl --kubeconfig "$KUBE" --context "$KUBE_CONTEXT" config view --minify -o 'jsonpath={.clusters[0].cluster.server}')" || server=""
  [ "$now" = "$KUBE_CONTEXT" ] && [[ $server == https://127.0.0.1:* ]] ||
    cant "$KUBE is not the cluster of this kit (context '$now', server '$server'), so nothing was done with it"
}
kc() {
  own_cluster
  kubectl --kubeconfig "$KUBE" --context "$KUBE_CONTEXT" --request-timeout=60s "$@"
}
helm_lab() {
  own_cluster
  "$BIN/helm" --kubeconfig "$KUBE" --kube-context "$KUBE_CONTEXT" "$@"
}

PHASE_S="${PHASE_S:-150}"    # one pod busy, then both: 5 minutes per setting
SAMPLE_S="${SAMPLE_S:-10}"
STEADY_SECONDS="${STEADY_SECONDS:-40}"
EXPORTER_WAIT_S="${EXPORTER_WAIT_S:-240}"
POLICY=clusterpolicies.nvidia.com/cluster-policy
SHARE_CM=gpw-shared-usage
REPLICAS=4
# The pod label and Service name of the exporter that is measured: the
# operator's, or in set-uid one of our own.
EXPORTER_APP=nvidia-dcgm-exporter
AGENT_NS=gpuwarden-system
# The label on what the script creates outside its own namespaces. It deletes
# by this label, so an object of the same name that is somebody else's stays.
OWN=gpw-lab=shared-usage
LOAD_IMAGE="$IMAGE_CUDA_PINNED"
LOAD_CMD='nvcc -O2 -o /tmp/shared-load /src/shared-load.cu && exec /tmp/shared-load'

step preflight       120 -                   gate   "a GPU that nothing else uses"
step prereqs         600 preflight           -      "packages"
step driver          900 prereqs             -      "NVIDIA driver (keeps the one that is there)"
step fetch           600 prereqs             -      "downloads"
step build           120 prereqs             -      "the gpuwarden binary you gave"
step toolkit         300 driver,fetch        -      "nvidia-container-toolkit"
step k3s             600 toolkit             -      "k3s"
step images          900 k3s                 -      "CUDA and busybox images"
step gpu-operator   1500 images              -      "GPU Operator"
step usage-setup     600 gpu-operator,build  -      "time slicing, tenants, the agent"
step set-default     900 usage-setup         -      "exporter as installed"
step set-vgpu        900 usage-setup         -      "KUBERNETES_VIRTUAL_GPUS=true"
step set-hostpid     900 usage-setup         -      "the same with hostPID"
step set-mps         900 usage-setup         -      "the same with MPS"
step set-uid         900 usage-setup         -      "virtual GPUs, pod UID and hostPID, our own exporter"
step restore         900 -                   always "put the cluster settings back"
step report          120 -                   always "one summary file"
step versions         60 -                   always "versions"
step sanitize        300 -                   always "copy without host names, addresses and ids"

step_preflight() {
  local apps port
  pf_base 40
  pf_gpu
  [ -x "${GPUWARDEN_BIN:-}" ] || pf_bad "set GPUWARDEN_BIN to a linux/amd64 gpuwarden (the build to be tried)"
  [ -z "${GPUWARDEN_BIN:-}" ] || bin_is_expected || pf_bad "GPUWARDEN_SHA256 is not set or is not the sum of GPUWARDEN_BIN"
  [ -f /sys/fs/cgroup/cgroup.controllers ] || pf_bad "needs cgroup v2"
  if driver_works; then
    apps="$("$NVIDIA_SMI" --query-compute-apps=pid,process_name --format=csv,noheader || true)"
    [ -z "$apps" ] || pf_bad "the GPU is in use, stop these first: $(printf '%s' "$apps" | tr '\n' ';')"
  fi
  # The Slurm lab leaves a dcgm-exporter in docker on its GPU nodes.
  if have docker && [ -n "$(docker ps -q -f name=gpw-dcgm 2>/dev/null)" ]; then
    pf_bad "the Slurm lab's exporter is running: docker rm -f gpw-dcgm"
  fi
  if [ ! -f "$LAB_HOME/k3s-installed" ]; then
    if have k3s || have kubelet; then pf_bad "Kubernetes is already on this machine and the kit did not install it"; fi
    for port in 6443 10250; do
      if ss -ltnH "sport = :$port" 2>/dev/null | grep . >/dev/null; then pf_bad "port $port is taken"; fi
    done
  fi
  pf_reach https://github.com https://get.helm.sh https://helm.ngc.nvidia.com/nvidia/index.yaml https://nvcr.io/v2/
  pf_done
}

bin_sum() { sha256sum "$GPUWARDEN_BIN" 2>/dev/null | cut -c1-64; }
bin_is_expected() { [ -n "${GPUWARDEN_SHA256:-}" ] && [ "$(bin_sum)" = "$GPUWARDEN_SHA256" ]; }
# Before step_build of common.sh: the file may have changed since preflight.
eval "$(declare -f step_build | sed '1s/^step_build/step_build_common/')"
step_build() {
  bin_is_expected || fail "GPUWARDEN_BIN does not have the sum in GPUWARDEN_SHA256"
  note "gpuwarden sha256 $(bin_sum)"
  step_build_common
}

step_prereqs() {
  systemctl stop unattended-upgrades apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
  apt_install jq pciutils curl ca-certificates
  pass
}

step_fetch() {
  local pids=() name sha
  fetch "$K3S_BASE/k3s" "$K3S_SHA" "$DL/k3s" & pids+=($!)
  fetch "$K3S_BASE/k3s-airgap-images-amd64.tar" "$K3S_AIRGAP_SHA" "$DL/k3s-airgap-images-amd64.tar" & pids+=($!)
  fetch "$K3S_INSTALL_URL" "$K3S_INSTALL_SHA" "$DL/k3s-install.sh" & pids+=($!)
  fetch "$HELM_URL" "$HELM_SHA" "$DL/helm.tar.gz" & pids+=($!)
  fetch "$GPU_OPERATOR_URL" "$GPU_OPERATOR_SHA" "$DL/gpu-operator.tgz" & pids+=($!)
  while read -r name sha; do
    fetch "$NCT_BASE/${name}_${NCT_VERSION}_amd64.deb" "$sha" "$DL/${name}_${NCT_VERSION}_amd64.deb" & pids+=($!)
  done <<<"$NCT_DEBS"
  wait_all "${pids[@]}" || fail "a download failed or had the wrong checksum"
  pass "${#pids[@]} files, checksums match"
}

# --- the two settings that are changed ---
# exporter_apply VGPU(true|false) HOSTPID(true|false). The interval is the same
# in all of them: the exporter's own 30s would give only 5 values per phase.
exporter_apply() {
  [ "$EXPORTER_APP" != gpw-uid ] || { uid_exporter_apply "$2"; return; }
  uid_exporter_delete
  local env='{"name":"DCGM_EXPORTER_INTERVAL","value":"5000"}'
  [ "$1" != true ] || env="$env,{\"name\":\"KUBERNETES_VIRTUAL_GPUS\",\"value\":\"true\"}"
  kc patch "$POLICY" --type merge -p "{\"spec\":{\"dcgmExporter\":{\"enabled\":true,\"hostPID\":$2,\"env\":[$env]}}}"
}

# --- set-uid: our own exporter ---
# The operator's exporter pod has no token to list pods with, and two exporters
# can't profile one GPU at once. So the operator's is switched off and a pod of
# the same image runs with a service account that may list pods.
uid_exporter_delete() {
  local rc=0
  kc -n "$GPU_NS" delete pod,service,serviceaccount -l "$OWN" --ignore-not-found --wait=true --timeout=60s || rc=1
  kc delete clusterrole,clusterrolebinding -l "$OWN" --ignore-not-found --timeout=60s || rc=1
  return "$rc"
}
# What is still there of it.
uid_exporter_left() {
  kc -n "$GPU_NS" get pod,service,serviceaccount -l "$OWN" -o name \
    && kc get clusterrole,clusterrolebinding -l "$OWN" -o name
}
# own_or_absent KIND NAME [NAMESPACE]: stop unless the object is not there or
# carries the script's label. An apply would take over somebody's object, and
# the clean-up would then delete it.
own_or_absent() {
  local found
  found="$(kc ${3:+-n "$3"} get "$1" "$2" --ignore-not-found -o 'jsonpath={.metadata.name}:{.metadata.labels.gpw-lab}')" ||
    cant "cannot tell whether $1 $2 exists, so nothing was changed"
  [ -z "$found" ] || [ "$found" = "$2:shared-usage" ] ||
    fail "$1 $2 exists already and this script did not make it, so nothing was changed. Look: kubectl ${3:+-n $3 }get $1 $2 -o yaml. Delete it, if it is yours: kubectl ${3:+-n $3 }delete $1 $2"
}
uid_exporter_room() {
  local kind
  for kind in pod service serviceaccount; do own_or_absent "$kind" gpw-uid "$GPU_NS"; done
  for kind in clusterrole clusterrolebinding; do own_or_absent "$kind" gpw-uid; done
}
no_operator_exporter() { [ -z "$(kc -n "$GPU_NS" get pods -l app=nvidia-dcgm-exporter -o name)" ]; }
uid_exporter_apply() { # HOSTPID
  local image
  image="$(cat "$LAB_HOME/exporter-image" 2>/dev/null || true)"
  [ -n "$image" ] || fail "the image of the operator's exporter is not known"
  uid_exporter_delete
  uid_exporter_room
  kc patch "$POLICY" --type merge -p '{"spec":{"dcgmExporter":{"enabled":false}}}'
  until_ok 180 no_operator_exporter || fail "SETTING NOT IN EFFECT: the operator's exporter is still there"
  kc apply -f - <<YAML
apiVersion: v1
kind: ServiceAccount
metadata: {name: gpw-uid, namespace: $GPU_NS, labels: {gpw-lab: shared-usage}}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: gpw-uid, labels: {gpw-lab: shared-usage}}
rules:
  - {apiGroups: [""], resources: [pods], verbs: [get, list, watch]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: gpw-uid, labels: {gpw-lab: shared-usage}}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: gpw-uid}
subjects: [{kind: ServiceAccount, name: gpw-uid, namespace: $GPU_NS}]
---
apiVersion: v1
kind: Service
metadata: {name: gpw-uid, namespace: $GPU_NS, labels: {gpw-lab: shared-usage}}
spec: {selector: {app: gpw-uid}, ports: [{port: 9400}]}
---
apiVersion: v1
kind: Pod
metadata: {name: gpw-uid, namespace: $GPU_NS, labels: {app: gpw-uid, gpw-lab: shared-usage}}
spec:
  serviceAccountName: gpw-uid
  hostPID: $1
  runtimeClassName: nvidia
  containers:
    - name: exporter
      image: $image
      securityContext: {privileged: true}
      env:
        - {name: DCGM_EXPORTER_LISTEN, value: ":9400"}
        - {name: DCGM_EXPORTER_KUBERNETES, value: "true"}
        - {name: DCGM_EXPORTER_COLLECTORS, value: /etc/dcgm-exporter/default-counters.csv}
        - {name: DCGM_EXPORTER_INTERVAL, value: "5000"}
        - {name: KUBERNETES_VIRTUAL_GPUS, value: "true"}
        - {name: DCGM_EXPORTER_KUBERNETES_ENABLE_POD_UID, value: "true"}
        - {name: NODE_NAME, valueFrom: {fieldRef: {fieldPath: spec.nodeName}}}
      readinessProbe: {httpGet: {path: /health, port: 9400}, periodSeconds: 5}
      volumeMounts: [{name: res, mountPath: /var/lib/kubelet/pod-resources, readOnly: true}]
  volumes: [{name: res, hostPath: {path: /var/lib/kubelet/pod-resources}}]
YAML
  kc -n "$GPU_NS" wait --for=condition=Ready pod/gpw-uid --timeout=180s
}

# What the running exporter pod has, as "vgpu=<bool> hostpid=<bool>", with
# " uid" after it for the pod UID option, or nothing when there is not exactly
# one Ready pod.
exporter_state() {
  kc -n "$GPU_NS" get pods -l "app=$EXPORTER_APP" -o json | python3 -I -c 'import json,sys
pods = [p for p in json.load(sys.stdin)["items"] if not p["metadata"].get("deletionTimestamp")]
if len(pods) != 1 or not any(c["type"] == "Ready" and c["status"] == "True" for c in pods[0]["status"].get("conditions", [])):
    sys.exit(0)
env = {e["name"]: e.get("value") for c in pods[0]["spec"]["containers"] for e in c.get("env", [])}
print("vgpu=%s hostpid=%s%s" % ("true" if env.get("KUBERNETES_VIRTUAL_GPUS") == "true" else "false",
                                "true" if pods[0]["spec"].get("hostPID") else "false",
                                " uid" if env.get("DCGM_EXPORTER_KUBERNETES_ENABLE_POD_UID") == "true" else ""))'
}
exporter_is() {
  local want="vgpu=$1 hostpid=$2"
  [ "$EXPORTER_APP" != gpw-uid ] || want="$want uid"
  [ "$(exporter_state)" = "$want" ]
}

sharing_apply() { # timeSlicing|mps
  kc apply -f - <<YAML
apiVersion: v1
kind: ConfigMap
metadata: {name: $SHARE_CM, namespace: $GPU_NS, labels: {gpw-lab: shared-usage}}
data:
  $1: |-
    version: v1
    flags: {migStrategy: none}
    sharing:
      $1:
        resources:
          - {name: nvidia.com/gpu, replicas: $REPLICAS}
YAML
  kc patch "$POLICY" --type merge -p "{\"spec\":{\"devicePlugin\":{\"config\":{\"name\":\"$SHARE_CM\",\"default\":\"$1\"}}}}"
}
shared_as() { replicas_are "$REPLICAS" && [ "$(node_label nvidia.com/gpu.sharing-strategy)" = "$1" ]; }
# The node keeps the old count for a moment and drops to 0 while the plugin
# restarts, so the new state has to hold.
steady() { # SHARING_STRATEGY
  local end=$((SECONDS + 300)) since=-1
  while [ "$SECONDS" -lt "$end" ]; do
    if shared_as "$1"; then
      [ "$since" -ge 0 ] || since=$SECONDS
      [ $((SECONDS - since)) -lt "$STEADY_SECONDS" ] || return 0
    else
      since=-1
    fi
    sleep 5
  done
  return 1
}

# --- the agent and the two pods ---
agent_import() { run k3s ctr -n k8s.io images import "$1"; }

# The hostPID agent: without it the records name no processes. AppArmor is
# lifted, or the agent cannot read the processes of other pods on Ubuntu.
agent_manifests() { # DIR
  local f
  mkdir -p "$1"
  for f in 01-serviceaccount.yaml 02-rbac.yaml optional/hostpid.yaml; do
    sed -E "s|image: ghcr.io/gustcol/gpuwarden:[^[:space:]]*|image: $AGENT_TAG|; s|--dcgm-url=.*|--dcgm-url=$DCGM_SVC_URL|; s|^( *)seLinuxOptions:|\1appArmorProfile:\n\1  type: Unconfined\n\1seLinuxOptions:|" \
      "$REPO_ROOT/deploy/agent/$f" >"$1/$(basename "$f")"
  done
}

# Before usage-setup changes anything.
usage_room() {
  local mark kind ns found
  mark="$(ns_mark "$AGENT_NS")" || cant "cannot tell whether namespace $AGENT_NS exists, so nothing was changed"
  [ -z "$mark" ] || [ "$mark" = shared-usage ] ||
    fail "namespace $AGENT_NS exists already and this script did not make it, so nothing was changed. Look: kubectl get all -n $AGENT_NS. Delete it, if it is yours: kubectl delete namespace $AGENT_NS"
  # The agent's cluster role and binding go with its namespace at the end. So
  # they are either an earlier run's, with that namespace, or not there.
  if [ -z "$mark" ]; then
    found="$(kc get clusterrole,clusterrolebinding gpuwarden-agent --ignore-not-found -o name)" ||
      cant "cannot tell whether an agent is installed, so nothing was changed"
    [ -z "$found" ] ||
      fail "an agent is installed already ($(printf '%s' "$found" | tr '\n' ' ')), so nothing was changed. Delete it, if it is yours: kubectl delete clusterrole,clusterrolebinding gpuwarden-agent"
  fi
  own_or_absent configmap "$SHARE_CM" "$GPU_NS"
  uid_exporter_room
  for ns in tenant-a tenant-b; do
    own_or_absent configmap gpw-shared-load "$ns"
    kind="gpw-share-${ns#tenant-}"
    found="$(kc -n "$ns" get pod "$kind" --ignore-not-found -o 'jsonpath={.metadata.labels.gpw-lab/load}:{.metadata.name}')" ||
      cant "cannot tell whether pod $ns/$kind exists, so nothing was changed"
    [ -z "$found" ] || [ "$found" = "true:$kind" ] ||
      fail "pod $ns/$kind exists already and this script did not make it, so nothing was changed"
  done
}
# FILE: what restore puts back. A setting that was not there is saved as null,
# which the merge patch takes away again.
policy_save() {
  kc get "$POLICY" -o json | python3 -I -c 'import json,sys
s = json.load(sys.stdin)["spec"]
e, d = s.get("dcgmExporter") or {}, s.get("devicePlugin") or {}
c = d.get("config")
if c is not None:  # a null takes away what the lab adds and was not there
    c = dict(c, name=c.get("name"), default=c.get("default"))
print(json.dumps({"spec": {"dcgmExporter": {k: e.get(k) for k in ("enabled", "hostPID", "env")},
                           "devicePlugin": {"config": c}}}))' >"$1"
}

cluster_uid() { local uid; uid="$(kc get namespace kube-system -o 'jsonpath={.metadata.uid}')" && [ -n "$uid" ] && echo "$uid"; }
# UID: whether the saved settings are of this cluster.
saved_here() {
  python3 -I -c 'import json,sys
sys.exit(0 if json.load(open(sys.argv[1])).get("cluster") == sys.argv[2] else 1)' "$LAB_HOME/usage-before.json" "$1" 2>/dev/null
}
# What restore puts back, and on which cluster. Written once: a repeat must not
# save the settings of the lab over it.
keep_before() {
  local file="$LAB_HOME/usage-before.json" uid
  uid="$(cluster_uid)" || cant "cannot tell which cluster this is, so nothing was changed"
  if [ -s "$file" ]; then
    saved_here "$uid" || fail "$file is not of this cluster (another one, or no record of which), so nothing was changed. Move it away once that cluster is as it was"
    return 0
  fi
  rm -f "$LAB_HOME/exporter-image"
  policy_save "$file.new" && python3 -I -c 'import json,sys
saved = json.load(open(sys.argv[1]))
saved["cluster"] = sys.argv[2]
json.dump(saved, open(sys.argv[1], "w"))' "$file.new" "$uid" && mv "$file.new" "$file" ||
    fail "could not save the settings, so nothing was changed"
}

step_usage_setup() {
  local dir="$STEP_DIR/manifests" ns
  [ "$(gpu_allocatable)" -ge 1 ] || cant "no allocatable nvidia.com/gpu"
  # A tenant namespace that exists is used and left, an agent that exists is not
  # ours to change.
  local mark
  usage_room
  keep_before
  # set-uid runs the same image. Kept, since the DaemonSet goes with the
  # operator's exporter.
  local image
  image="$(kc -n "$GPU_NS" get daemonset nvidia-dcgm-exporter -o 'jsonpath={.spec.template.spec.containers[0].image}' 2>/dev/null || true)"
  [ -z "$image" ] || printf '%s\n' "$image" >"$LAB_HOME/exporter-image"
  sharing_apply timeSlicing
  steady time-slicing || fail "SETTING NOT IN EFFECT: the node does not advertise $REPLICAS time sliced replicas"
  for ns in tenant-a tenant-b; do
    mark="$(ns_mark "$ns")" || cant "cannot tell whether namespace $ns exists"
    [ -n "$mark" ] || ns_create "$ns" shared-usage
    kc -n "$ns" create configmap gpw-shared-load --from-file="$KIT_DIR/shared-load.cu" --dry-run=client -o yaml |
      kc label --local -f - "$OWN" -o yaml | kc apply -f -
  done
  agent_image "$LAB_HOME/agent.tar"
  agent_import "$LAB_HOME/agent.tar" || fail "could not import the agent image"
  mark="$(ns_mark "$AGENT_NS")" || cant "cannot tell whether namespace $AGENT_NS exists"
  [ -n "$mark" ] || ns_create "$AGENT_NS" shared-usage
  agent_manifests "$dir"
  if ! grep -q "image: $AGENT_TAG" "$dir/hostpid.yaml" || ! grep -q 'type: Unconfined' "$dir/hostpid.yaml"; then
    fail "could not prepare the agent manifest (deploy/agent changed?)"
  fi
  kc apply -f "$dir/hostpid.yaml" -f "$dir/01-serviceaccount.yaml" -f "$dir/02-rbac.yaml"
  kc -n "$AGENT_NS" rollout status ds/gpuwarden-agent-hostpid --timeout=240s || fail "the agent did not become ready"
  pass "time slicing with $REPLICAS replicas, tenant-a and tenant-b, the hostPID agent"
}

load_yaml() { # NAMESPACE NAME
  cat <<YAML
apiVersion: v1
kind: Pod
metadata: {name: $2, namespace: $1, labels: {app.kubernetes.io/managed-by: gpuwarden-lab, gpw-lab/load: "true"}}
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  terminationGracePeriodSeconds: 1
  securityContext: {runAsNonRoot: true, runAsUser: 1001, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: load
      image: $LOAD_IMAGE
      command: ["sh", "-c", "$LOAD_CMD"]
      volumeMounts: [{name: src, mountPath: /src}]
      securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: ["ALL"]}}
      resources:
        requests: {cpu: 500m, memory: 1Gi, nvidia.com/gpu: "1"}
        limits: {cpu: "4", memory: 4Gi, nvidia.com/gpu: "1"}
  volumes: [{name: src, configMap: {name: gpw-shared-load}}]
YAML
}
# Fails when a load pod is not confirmed gone.
pods_off() {
  local ns rc=0
  for ns in tenant-a tenant-b; do
    kc -n "$ns" delete pod -l gpw-lab/load=true --ignore-not-found --wait=true --timeout=90s || rc=1
  done
  return "$rc"
}
load_ready() { kc -n "$1" logs "$2" 2>/dev/null | grep -x READY >/dev/null; }
make_busy() { kc -n "$1" exec "$2" -- touch /tmp/busy; }

# --- samples ---
exporter_metrics() { kc get --raw "/api/v1/namespaces/$GPU_NS/services/$EXPORTER_APP:9400/proxy/metrics"; }
metrics_name_a_pod() { exporter_metrics | grep -E '^DCGM_FI_DEV_GPU_UTIL(_RATIO)?\{.*pod="gpw-share-' >/dev/null; }

# PREFIX: what the driver says, and which pod each of its processes belongs to.
sample_smi() {
  "$NVIDIA_SMI" pmon -c 1 -s um >"$1.pmon" 2>&1 || true
  "$NVIDIA_SMI" --query-gpu=utilization.gpu,memory.used --format=csv >"$1.gpu" 2>&1 || true
  "$NVIDIA_SMI" --query-compute-apps=pid,process_name,used_memory --format=csv >"$1.apps" 2>&1 || true
  "$NVIDIA_SMI" >"$1.smi" 2>&1 || true
  local pid uid
  awk '$1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ {print $2}' "$1.pmon" | while read -r pid; do
    uid="$(grep -oE 'pod[0-9a-f]{8}([-_][0-9a-f]{4}){3}[-_][0-9a-f]{12}' "/proc/$pid/cgroup" 2>/dev/null | head -n 1 | cut -c4- | tr _ - || true)"
    printf '%s\t%s\n' "$pid" "$(awk -v u="$uid" '$1 == u {print $2}' "$STEP_DIR/pod-uids")"
  done >"$1.pids"
}

phase() { # NAME
  local end=$((SECONDS + PHASE_S)) n=0 p
  echo "$(date -u +%FT%TZ) phase $1" | tee -a "$STEP_DIR/timeline.txt"
  while [ "$SECONDS" -lt "$end" ]; do
    n=$((n + 1))
    p="$STEP_DIR/samples/$1-$(printf '%03d' "$n")"
    date -u +%FT%TZ >"$p.time"
    exporter_metrics >"$p.prom" || note "sample $1 $n: could not read the exporter"
    sample_smi "$p"
    sleep "$SAMPLE_S"
  done
}

# mps_control COMMAND: ask the MPS control daemon of the device plugin.
# https://docs.nvidia.com/deploy/mps/latest/appendix-tools-and-interface-reference.html
mps_control() {
  local pod
  pod="$(kc -n "$GPU_NS" get pods -l app=nvidia-device-plugin-mps-control-daemon -o 'jsonpath={.items[0].metadata.name}')" || return 1
  [ -n "$pod" ] || return 1
  printf '%s\n' "$1" | kc -n "$GPU_NS" exec -i "$pod" -c mps-control-daemon-ctr -- \
    env CUDA_MPS_PIPE_DIRECTORY=/mps/nvidia.com/gpu/pipe CUDA_MPS_LOG_DIRECTORY=/mps/nvidia.com/gpu/log nvidia-cuda-mps-control
}
# FILE: the servers, their clients and ps. A failure is noted, not fatal.
mps_clients() {
  local pid servers
  if ! servers="$(mps_control get_server_list 2>&1)"; then
    printf 'get_server_list failed: %s\n' "$servers" >"$1"
    note "the MPS control daemon could not be asked for its clients (see $(basename "$1"))"
    return 0
  fi
  {
    printf 'get_server_list:\n%s\n' "$servers"
    for pid in $(printf '%s\n' "$servers" | grep -xE '[0-9]+' || true); do
      printf 'get_client_list %s:\n' "$pid"
      mps_control "get_client_list $pid" 2>&1 || echo "failed"
    done
    printf 'ps:\n'
    mps_control ps 2>&1 || echo "failed"
  } >"$1"
}

# The loads run and share the GPU the way this setting says. Without this a
# setting that did nothing is measured as if it had.
check_sharing() { # STRATEGY SAMPLE_PREFIX
  local mps=no loads
  if grep -q 'nvidia-cuda-mps' "$2.apps" "$2.smi"; then mps=yes; fi
  loads="$(grep -c 'shared-load' "$2.apps" || true)"
  if [ "$1" = mps ]; then
    [ "$mps" = yes ] || fail "SETTING NOT IN EFFECT: MPS was asked for and nvidia-smi lists no nvidia-cuda-mps-server"
    # NVML shows the server, and may or may not show the clients.
    note "under MPS nvidia-smi lists $loads load processes by name"
  else
    [ "$loads" -ge 2 ] || fail "SETTING NOT IN EFFECT: nvidia-smi lists $loads load processes, not 2 (see samples)"
    [ "$mps" = no ] || fail "SETTING NOT IN EFFECT: time slicing was asked for and an MPS server is running"
  fi
}

# The agent's records since the loads went busy. correlate runs again on them
# later, so a setting that fails or runs out of time keeps them too.
save_records() {
  kc -n "$AGENT_NS" logs ds/gpuwarden-agent-hostpid --since-time="$AGENT_SINCE" | grep '^{' >"$STEP_DIR/agent.jsonl"
}
keep_state() {
  local d="$STEP_DIR/cluster" ns
  mkdir -p "$d"
  if [ -n "$AGENT_SINCE" ] && [ ! -s "$STEP_DIR/agent.jsonl" ]; then save_records || true; fi
  kc -n "$GPU_NS" get pods -l "app=$EXPORTER_APP" -o yaml >"$d/exporter-pod.yaml" 2>&1 || true
  kc -n "$GPU_NS" logs -l "app=$EXPORTER_APP" --tail=2000 >"$d/exporter.log" 2>&1 || true
  kc -n "$GPU_NS" logs -l app=nvidia-device-plugin-daemonset --all-containers --prefix --tail=2000 >"$d/device-plugin.log" 2>&1 || true
  kc -n "$GPU_NS" logs -l app=nvidia-device-plugin-mps-control-daemon --all-containers --prefix --tail=2000 >"$d/mps-daemon.log" 2>&1 || true
  kc get nodes -o 'jsonpath={range .items[*]}{.metadata.labels}{"\n"}{.status.allocatable}{"\n"}{end}' >"$d/node.txt" 2>&1 || true
  for ns in tenant-a tenant-b; do
    kc -n "$ns" describe pod -l gpw-lab/load=true >"$d/$ns-pod.txt" 2>&1 || true
    kc -n "$ns" logs -l gpw-lab/load=true --tail=200 >"$d/$ns.log" 2>&1 || true
  done
}
leave_setting() { keep_state; pods_off || note "a load pod could not be deleted"; }
AGENT_SINCE=""

measure() { # VGPU HOSTPID SHARING_KEY STRATEGY
  local rc=0 ns name first platform="$GPU_NS,$AGENT_NS"
  [ "$(gpu_allocatable)" -ge 1 ] || cant "no allocatable nvidia.com/gpu"
  mkdir -p "$STEP_DIR/samples"
  trap leave_setting EXIT
  pods_off || fail "a load pod of the setting before could not be deleted"
  printf 'vgpu=%s\nhostPID=%s\nsharing=%s\n' "$1" "$2" "$4" >"$STEP_DIR/setting.txt"
  printf -- '--platform-namespaces %s\n' "$platform" >"$STEP_DIR/correlate-args.txt"
  sharing_apply "$3"
  steady "$4" || fail "SETTING NOT IN EFFECT: the node does not advertise $REPLICAS replicas with strategy $4 (label now '$(node_label nvidia.com/gpu.sharing-strategy)', $(gpu_allocatable) allocatable)"
  if [ "$3" = mps ]; then
    kc -n "$GPU_NS" rollout status ds/nvidia-device-plugin-mps-control-daemon --timeout=240s \
      || fail "SETTING NOT IN EFFECT: the MPS control daemon is not ready"
  fi
  exporter_apply "$1" "$2"
  until_ok "$EXPORTER_WAIT_S" exporter_is "$1" "$2" \
    || fail "SETTING NOT IN EFFECT: wanted vgpu=$1 hostpid=$2, the exporter pod has '$(exporter_state)'"
  for name in a b; do
    load_yaml "tenant-$name" "gpw-share-$name" | kc apply -f -
  done
  for name in a b; do
    until_ok 240 load_ready "tenant-$name" "gpw-share-$name" || { kc -n "tenant-$name" describe pod "gpw-share-$name" || true; kc -n "tenant-$name" logs "gpw-share-$name" || true; fail "the load in tenant-$name did not start"; }
  done
  for ns in tenant-a tenant-b; do
    kc -n "$ns" get pods -l gpw-lab/load=true -o 'jsonpath={range .items[*]}{.metadata.uid} {.metadata.namespace}/{.metadata.name}{"\n"}{end}'
  done >"$STEP_DIR/pod-uids"
  until_ok 120 metrics_name_a_pod || note "after 2 minutes no utilization sample names a load pod"
  AGENT_SINCE="$(date -u +%FT%TZ)"
  make_busy tenant-a gpw-share-a || fail "could not make tenant-a busy"
  sleep "$SAMPLE_S"
  sample_smi "$STEP_DIR/samples/check"
  [ "$3" != mps ] || mps_clients "$STEP_DIR/samples/mps-clients.txt"
  check_sharing "$4" "$STEP_DIR/samples/check"
  exporter_metrics >"$STEP_DIR/samples/check.prom" || fail "could not read the exporter"
  # The label the exporter adds only when it treats the GPU as shared.
  if grep -E '^DCGM_FI_.*[{,]vgpu="' "$STEP_DIR/samples/check.prom" >/dev/null; then first=true; else first=false; fi
  [ "$first" = "$1" ] || fail "SETTING NOT IN EFFECT: vgpu=$1 was asked for, a vgpu label in the metrics: $first"
  phase one-busy
  make_busy tenant-b gpw-share-b || fail "could not make tenant-b busy"
  phase both-busy
  [ "$3" != mps ] || mps_clients "$STEP_DIR/samples/mps-clients-end.txt"
  save_records || fail "the agent wrote no records"
  "$GPUWARDEN" correlate --telemetry "$STEP_DIR/agent.jsonl" --platform-namespaces "$platform" \
    --json "$STEP_DIR/correlate.json" >"$STEP_DIR/correlate.txt" 2>&1 || rc=$?
  cat "$STEP_DIR/correlate.txt"
  case "$rc" in 0 | 1 | 3) ;; *) fail "correlate exit $rc" ;; esac
  pass "measured: vgpu=$1 hostPID=$2 $4, $(wc -l <"$STEP_DIR/agent.jsonl" | tr -d ' ') agent records, correlate exit $rc"
}
step_set_default() { measure false false timeSlicing time-slicing; }
step_set_vgpu() { measure true false timeSlicing time-slicing; }
step_set_hostpid() { measure true true timeSlicing time-slicing; }
step_set_mps() { measure true true mps mps; }
# The last one: it leaves the operator's exporter off and the agent reading ours.
# usage-setup points the agent back.
step_set_uid() {
  local dir="$STEP_DIR/manifests"
  EXPORTER_APP=gpw-uid
  DCGM_SVC_URL="http://gpw-uid.$GPU_NS.svc:9400/metrics"
  agent_manifests "$dir"
  kc apply -f "$dir/hostpid.yaml"
  kc -n "$AGENT_NS" rollout status ds/gpuwarden-agent-hostpid --timeout=240s || fail "the agent did not become ready"
  measure true true timeSlicing time-slicing
}

policy_restore() {
  local patch
  patch="$(python3 -I -c 'import json,sys
print(json.dumps({"spec": json.load(open(sys.argv[1]))["spec"]}))' "$LAB_HOME/usage-before.json")" || return 1
  kc patch "$POLICY" --type merge -p "$patch"
}
# Whether the policy, read back, has what policy_save saved. A setting that was
# not there may have the default of the definition.
policy_is_back() {
  local now="$LAB_HOME/usage-now.json"
  policy_save "$now" || return 1
  python3 -I -c 'import json,sys
saved, now = (json.load(open(f))["spec"] for f in sys.argv[1:])
def clean(v):
    return {k: x for k, x in v.items() if x is not None} if isinstance(v, dict) else v
def back(part, key):
    was, got = clean(saved[part].get(key)), clean(now[part].get(key))
    if was is not None:
        return got == was
    if key == "enabled":
        return got in (None, True)
    return not (any(got.values()) if isinstance(got, dict) else got)
sys.exit(0 if all(back(p, k) for p in saved for k in saved[p]) else 1)' "$LAB_HOME/usage-before.json" "$now"
}
# "vgpu=<bool> hostpid=<bool>" as the operator's exporter had it before the
# lab, or nothing when it was switched off.
exporter_before() {
  python3 -I -c 'import json,sys
e = json.load(open(sys.argv[1]))["spec"]["dcgmExporter"]
env = {v["name"]: v.get("value") for v in e.get("env") or []}
if e.get("enabled") is not False:
    print("vgpu=%s hostpid=%s" % ("true" if env.get("KUBERNETES_VIRTUAL_GPUS") == "true" else "false",
                                  "true" if e.get("hostPID") else "false"))' "$LAB_HOME/usage-before.json"
}
exporter_back() { [[ "$(exporter_state)" == "$1"* ]]; }
ns_gone() { local found; found="$(kc get namespace "$1" --ignore-not-found -o name)" && [ -z "$found" ]; }
# NS...: fills NS_LEFT with those that are not confirmed gone.
NS_LEFT=""
namespaces_gone() {
  local ns
  NS_LEFT=""
  for ns in "$@"; do ns_gone "$ns" || NS_LEFT="$NS_LEFT $ns"; done
  [ -z "$NS_LEFT" ]
}
# Removes the namespaces that usage-setup made, and says what it leaves. A
# namespace can take a while, or hang on a finalizer: that is for its owner to
# judge, so none is ever removed here.
lab_namespaces_off() {
  local ns mark rc=0 asked=()
  for ns in tenant-a tenant-b "$AGENT_NS"; do
    if ! mark="$(ns_mark "$ns")"; then
      note "cannot tell who made namespace $ns, so it is left: kubectl get namespace $ns -o yaml"
      rc=1
    elif [ "$mark" = shared-usage ]; then
      # The cluster role goes first: the marked namespace is the proof for it.
      [ "$ns" != "$AGENT_NS" ] || kc delete clusterrole,clusterrolebinding gpuwarden-agent --ignore-not-found ||
        { rc=1; continue; }
      kc delete namespace "$ns" --ignore-not-found --wait=false || rc=1
      asked+=("$ns")
    elif [ -n "$mark" ]; then
      note "namespace $ns was not made by this script and is left. Delete it, if it is yours: kubectl delete namespace $ns"
      [ "$ns" = "$AGENT_NS" ] || kc -n "$ns" delete configmap -l "$OWN" --ignore-not-found || rc=1
    fi
  done
  [ "${#asked[@]}" = 0 ] || until_ok "${NS_WAIT_S:-180}" namespaces_gone "${asked[@]}" || true
  return "$rc"
}

# With no saved settings there is nothing to write back. That the lab left
# nothing is only said after a look.
restore_unsaved() {
  local found="" out ns mark
  local by_hand="Check by hand: kubectl get $POLICY -o yaml (spec.devicePlugin.config must not name $SHARE_CM; in spec.dcgmExporter, env, hostPID and enabled must be what you had, and the lab sets DCGM_EXPORTER_INTERVAL=5000, KUBERNETES_VIRTUAL_GPUS=true, hostPID true and enabled false); kubectl get namespace tenant-a tenant-b $AGENT_NS; kubectl get pod,service,serviceaccount,configmap -A -l $OWN; kubectl get clusterrole,clusterrolebinding -l $OWN"
  local unread="there are no saved settings, and the cluster could not be read, so it is not known whether the lab left something. $by_hand"
  [ -f "$KUBE" ] || [ -f "$LAB_HOME/k3s-installed" ] || pass "nothing was changed: the kit has installed no Kubernetes here"
  out="$(kc get crd clusterpolicies.nvidia.com --ignore-not-found -o name)" || cant "$unread"
  if [ -n "$out" ]; then
    out="$(kc get "$POLICY" --ignore-not-found -o 'jsonpath={.spec.devicePlugin.config.name}')" || cant "$unread"
    [ "$out" != "$SHARE_CM" ] || found="the ClusterPolicy names $SHARE_CM"
    out="$(kc get "$POLICY" --ignore-not-found -o 'jsonpath={range .spec.dcgmExporter.env[*]}{.name}={.value}{"\n"}{end}')" || cant "$unread"
    out="$(grep -Ex 'DCGM_EXPORTER_INTERVAL=5000|KUBERNETES_VIRTUAL_GPUS=true' <<<"$out" | tr '\n' ' ')" || true
    [ -z "$out" ] || found="$found the exporter of the ClusterPolicy has $out"
  fi
  for ns in tenant-a tenant-b "$AGENT_NS"; do
    mark="$(ns_mark "$ns")" || cant "$unread"
    [ "$mark" != shared-usage ] || found="$found namespace/$ns"
  done
  out="$(kc get pod,service,serviceaccount,configmap -A -l "$OWN" -o name &&
    kc get clusterrole,clusterrolebinding -l "$OWN" -o name &&
    kc get pod -A -l gpw-lab/load=true -o name)" || cant "$unread"
  [ -z "$out" ] || found="$found $(printf '%s' "$out" | tr '\n' ' ')"
  [ -z "$found" ] || fail "there are no saved settings, but something of the lab is there: $found. This step changed nothing. $by_hand"
  pass "nothing was changed"
}

step_restore() {
  local want left problem="" unseen=""
  [ -s "$LAB_HOME/usage-before.json" ] || restore_unsaved
  local uid
  uid="$(cluster_uid)" || cant "cannot tell which cluster this is, so nothing was changed"
  saved_here "$uid" ||
    fail "$LAB_HOME/usage-before.json is not of this cluster (another one, no record of which, or it cannot be read), so nothing was changed"
  pods_off || problem="a load pod could not be deleted"
  # The settings go back whatever happens to our own exporter.
  uid_exporter_delete || note "could not delete all of the gpw-uid exporter"
  policy_restore || fail "could not put the settings back: $LAB_HOME/usage-before.json has the patch for $POLICY"
  kc -n "$GPU_NS" delete configmap -l "$OWN" --ignore-not-found
  lab_namespaces_off || problem="${problem:+$problem; }not all lab namespaces could be removed, see the notes"
  want="$(exporter_before)" || fail "could not read $LAB_HOME/usage-before.json"
  if [ -z "$want" ] || [ ! -s "$LAB_HOME/exporter-image" ]; then
    unseen="the operator ran no exporter before the lab, so none was seen running"
  elif ! until_ok "$EXPORTER_WAIT_S" exporter_back "$want"; then
    problem="${problem:+$problem; }no Ready exporter pod of the operator with $want after ${EXPORTER_WAIT_S}s (now '$(exporter_state)')"
  fi
  if ! left="$(uid_exporter_left)"; then
    problem="${problem:+$problem; }could not see whether something of gpw-uid is left"
  elif [ -n "$left" ]; then
    problem="${problem:+$problem; }left of our own exporter, delete by hand: $(printf '%s' "$left" | tr '\n' ' ')"
  fi
  policy_is_back || problem="${problem:+$problem; }the policy, read back, does not have the saved settings"
  local stuck=""
  [ -z "$NS_LEFT" ] ||
    stuck="these namespaces are still there:$NS_LEFT. Look: kubectl get namespace NAME -o yaml (status.conditions says what holds it; a finalizer is for you to judge)"
  # The saved settings are kept on a failure, so restore can be run again. Not
  # for a namespace alone: the policy has been read back by then.
  if [ -n "$problem" ]; then fail "the settings are put back, but $problem${stuck:+; $stuck}"; fi
  rm -f "$LAB_HOME/usage-before.json"
  [ -z "$stuck" ] || fail "the settings are put back, but $stuck"
  [ -z "$unseen" ] || cant "the settings are put back; $unseen"
  pass "exporter and device plugin settings are as before, what the script made is removed"
}

step_report() {
  run python3 -I "$KIT_DIR/shared-usage-report.py" "$RESULTS" >"$RESULTS/shared-usage.md" || fail "the summary could not be written"
  cat "$RESULTS/shared-usage.md"
  pass "shared-usage.md"
}

# A dry run without a GPU replaces steps and helpers with stand-ins.
# shellcheck source=/dev/null
[ -z "${LAB_STANDINS:-}" ] || . "$LAB_STANDINS"
# Before a step that uses the cluster does anything: inside $(...) a refusal
# would only end that subshell.
if [ "${1:-}" = --run-step ] && [ -f "$KUBE" ]; then
  case "${2:-}" in gpu-operator | usage-setup | set-* | restore) own_cluster ;; esac
fi
run_session "$@"
