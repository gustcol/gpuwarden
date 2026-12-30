# shellcheck shell=bash
# The rule steps of two-node.sh: a bad and a good example for each GPU rule, a
# live scan, and one line per rule in rules.txt. Source from two-node.sh.

PLATFORM_NS="$GPU_NS,gpuwarden-system,dra-driver,kueue-system,volcano-system,hami-system"
# Every GPU rule of the catalogue. The tally names each one, run or not.
GPU_RULES="008 009 019 020 035 036 037 038 045 046 047 048 049 050 051 052 054 056 057 062 065 067 081 082 304 305 306 307 309"
not_possible() {
  case "$1" in
    082) echo "needs KubeVirt and a GPU given to virtual machines by VFIO; not scripted for these VMs" ;;
    304 | 305 | 307) echo "needs a GPU and node in confidential computing mode; an A100 has none" ;;
    306) echo "needs Kata sandbox workloads, which need nested virtualization" ;;
    309) echo "needs a confidential node that offers passthrough GPUs" ;;
  esac
}

LBL="gpw-lab: rules"
ns_new() { # NAME [EXTRA_LABELS]
  printf -- '---\napiVersion: v1\nkind: Namespace\nmetadata: {name: %s, labels: {%s%s}}\n' "$1" "$LBL" "${2:+, $2}"
}
# mkpod NS NAME: what varies comes from G (GPUs), RES, NODE, IMG, CMD, ENVS,
# SPEC (more pod fields), CRES (more limits), MNT.
mkpod() {
  local limits="" node="" env="" mnt=""
  [ "${G:-0}" = 0 ] || limits="${RES:-nvidia.com/gpu}: \"${G}\""
  [ -z "${CRES:-}" ] || limits="${limits:+$limits, }$CRES"
  [ -z "${NODE:-}" ] || node="nodeSelector: {kubernetes.io/hostname: $NODE}, "
  [ -z "${ENVS:-}" ] || env=", env: [$ENVS]"
  [ -z "${MNT:-}" ] || mnt=", volumeMounts: [$MNT]"
  printf -- '---\napiVersion: v1\nkind: Pod\nmetadata: {name: %s, namespace: %s}\n' "$2" "$1"
  printf 'spec: {restartPolicy: Never, terminationGracePeriodSeconds: 1, automountServiceAccountToken: false, %s%s%scontainers: [{name: c, image: "%s", command: %s%s%s, resources: {limits: {%s}}}]}\n' \
    "$node" "${SPEC:-}" "${SPEC:+, }" "${IMG:-$IMAGE_BUSYBOX}" "${CMD:-[sleep, \"3600\"]}" "$env" "$mnt" "$limits"
}
quota() { # NS KEY VALUE
  printf -- '---\napiVersion: v1\nkind: ResourceQuota\nmetadata: {name: q, namespace: %s}\nspec: {hard: {"%s": "%s"}}\n' "$1" "$2" "$3"
}
# absent KIND NAME [NAMESPACE]: stop unless a lookup that works shows that it is
# not there. What a step installs it also removes, so it may not be there before.
absent() {
  local found
  found="$(kc ${3:+-n "$3"} get "$1" "$2" --ignore-not-found -o name)" ||
    cant "cannot tell whether $1 $2 exists, so nothing was changed"
  [ -z "$found" ] ||
    fail "$1 $2 exists already, so this step changed nothing. Look: kubectl ${3:+-n $3 }get $1 $2 -o yaml. ${ROOM_FIRST:-}Delete it, if it is left over from this lab: kubectl ${3:+-n $3 }delete $1 $2"
}
# no_crds GROUP: the same for every definition of an API group.
no_crds() {
  local found
  found="$(kc get crd -o name)" || cant "cannot list the custom resource definitions, so nothing was changed"
  found="$(grep -E "[./]${1//./\\.}\$" <<<"$found" || true)"
  [ -z "$found" ] ||
    fail "definitions of $1 exist already, so this step changed nothing: $(tr '\n' ' ' <<<"$found"). ${ROOM_FIRST:-}Delete them, if they are left over from this lab: kubectl delete $(tr '\n' ' ' <<<"$found")"
}
# label_state NODE KEY: "-" when the node does not have the label, "=VALUE" when
# it does. Fails when the node cannot be read.
label_state() {
  kc get node "$1" -o json | python3 -I -c 'import json,sys
labels = json.load(sys.stdin)["metadata"].get("labels") or {}
print("=" + labels[sys.argv[1]] if sys.argv[1] in labels else "-")' "$2"
}
# The labels a step will change, as "node|key|state before|values the step sets".
SAVED_LABELS=()
# label_room NODE KEY ALLOWED [SETS...]: before the trap of a step. Stops when
# the node cannot be read, or has the label with a value other than ALLOWED:
# what is there then is somebody's. Keeps what is there for labels_back.
label_room() {
  local node="$1" key="$2" allowed="$3" state back="$2-"
  shift 3
  # Removing this label does not turn MIG off; the value all-disabled does.
  [ "$key" != nvidia.com/mig.config ] || back="$key=all-disabled --overwrite"
  state="$(label_state "$node" "$key")" || cant "cannot read node $node, so nothing was changed"
  [ "$state" = - ] || [ "$state" = = ] || [ "$state" = "=$allowed" ] ||
    fail "node $node has the label $key=${state#=} already, which this step would change: nothing was changed. If a killed run of this lab left it: kubectl label node $node $back"
  SAVED_LABELS+=("$node|$key|$state|$*")
}
label_was() { if [ "$1" = - ]; then echo "not there"; else echo "'${1#=}'"; fi; }
# Writes back what label_room saw. A value the step did not set was written by
# somebody else during the run, and stays.
labels_back() {
  local entry node key before sets now
  for entry in ${SAVED_LABELS[@]+"${SAVED_LABELS[@]}"}; do
    IFS='|' read -r node key before sets <<<"$entry"
    if ! now="$(label_state "$node" "$key")"; then
      unconfirmed "cannot read node $node, so its label $key is not confirmed back (before the run: $(label_was "$before"))"
      continue
    fi
    [ "$now" != "$before" ] || continue
    if [[ $now != =* ]] || [[ " $sets " != *" ${now#=} "* ]]; then
      note "the label $key of node $node was changed during the run and is left ($now now, $before before)"
    elif [ "$before" = - ]; then
      kc label node "$node" "$key-" ||
        unconfirmed "could not remove the label: kubectl label node $node $key-"
    else
      kc label node "$node" "$key=${before#=}" --overwrite ||
        unconfirmed "could not put the label back: kubectl label node $node $key=${before#=} --overwrite"
    fi
  done
}
# A namespace of the lab that exists without the lab's label is somebody's: an
# apply would label it, and clean_rules would then delete it.
rules_room() { # FILE
  local ns found
  for ns in $(sed -n '/^kind: Namespace$/{n;s/^metadata: {name: \([^,}]*\).*/\1/p;}' "$1" | sort -u); do
    found="$(kc get namespace "$ns" --ignore-not-found -o 'jsonpath={.metadata.name}:{.metadata.labels.gpw-lab}')" ||
      cant "cannot tell whether namespace $ns exists, so nothing was applied"
    [ -z "$found" ] || [ "$found" = "$ns:rules" ] ||
      fail "namespace $ns exists already and is not the lab's, so nothing was applied. Delete it, if it is yours: kubectl delete namespace $ns"
  done
}
apply_yaml() { # FILE: a failed object is noted, the rest goes on
  rules_room "$1"
  kc apply -f "$1" >>"$STEP_DIR/apply.log" 2>&1 || note "not every object of $(basename "$1") was accepted: $(grep -i 'error\|forbidden\|invalid' "$STEP_DIR/apply.log" | tail -n 2 | tr '\n' ' ')"
}
ready() { # NS POD...
  local ns="$1" p
  shift
  for p in "$@"; do
    until_ok "${READY_S:-180}" kc wait --for=condition=Ready -n "$ns" "pod/$p" --timeout=5s || { note "pod $ns/$p did not become Ready"; return 1; }
  done
}
clean_rules() {
  kc delete clusterrolebinding,clusterrole -l gpw-lab=rules --ignore-not-found >/dev/null ||
    unconfirmed "could not delete the lab's cluster roles: kubectl get clusterrole,clusterrolebinding -l gpw-lab=rules"
  kc delete namespace -l gpw-lab=rules --ignore-not-found --wait=true --timeout=150s >/dev/null ||
    unconfirmed "a lab namespace is not confirmed gone: kubectl get namespace -l gpw-lab=rules"
}

scan_to() { # NAME
  gw_scan "$STEP_DIR/$1.json" --platform-namespaces "$PLATFORM_NS"
}
# gw_scan of k8s.sh does not name the context.
gw_scan() { # OUT [ARGS...]
  local out="$1" rc=0 c
  shift
  c="$(ctx)" || exit "$E_CANT"
  "$GPUWARDEN" scan --live --cli kubectl --kubeconfig "$KUBE" --context "$c" --platform-namespaces "$GPU_NS" --json "$out" "$@" >"$out.txt" 2>&1 || rc=$?
  [ -s "$out" ] || { cat "$out.txt"; fail "the scan wrote no report (exit $rc)"; }
}
judge() { # SCAN_NAME RULE SELECTOR...
  local f="$STEP_DIR/$1.json" rule="GPW-$2"
  shift 2
  python3 -I "$KIT_DIR/rule-check.py" "$f" "$rule" "$@" || echo unreadable
}

STEP_BAD=0
# result RULE BAD GOOD [HOW]: the line of one rule.
result() {
  local line="GPW-$1 bad=$2 good=$3${4:+ ($4)}"
  echo "$line"
  printf '%s\n' "$line" >>"$RESULTS/rules.txt"
  printf '%s\n' "$line" >>"$STEP_DIR/notes"
  case "$2" in found | refused-by-apiserver) ;; *) STEP_BAD=1 ;; esac
  case "$3" in quiet | quiet-with-note*) ;; *) STEP_BAD=1 ;; esac
}
rules_end() { [ "$STEP_BAD" = 0 ] || fail "not every rule gave bad=found and good=quiet"; pass; }

# --- rules judged from objects: everything at once, one scan ---
sec_binding() { # NAME VERBS
  printf -- '---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: %s, labels: {%s}}\nrules: [{apiGroups: [resource.k8s.io], resources: [resourceslices], verbs: [%s]}]\n' "$1" "$LBL" "$2"
  printf -- '---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: {name: %s, labels: {%s}}\nroleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: %s}\nsubjects: [{kind: ServiceAccount, name: default, namespace: gpw-r054}]\n' "$1" "$LBL" "$1"
}
vllm() { # NS TAG: a workload that never starts a pod
  printf -- '---\napiVersion: apps/v1\nkind: Deployment\nmetadata: {name: vllm, namespace: %s}\nspec: {replicas: 0, selector: {matchLabels: {app: vllm}}, template: {metadata: {labels: {app: vllm}}, spec: {containers: [{name: c, image: "docker.io/vllm/vllm-openai:%s"}]}}}\n' "$1" "$2"
}
spec_examples() {
  local r g
  for r in 008 009 019 020 045 047 056 062; do
    for g in bad good; do ns_new "gpw-r$r-$g"; done
  done
  for r in 065-a 065-b 054; do ns_new "gpw-r$r"; done

  SPEC='volumes: [{name: d, hostPath: {path: /dev/nvidia0}}]' MNT='{name: d, mountPath: /dev/nvidia0}' mkpod gpw-r008-bad p
  SPEC='volumes: [{name: d, emptyDir: {medium: Memory}}]' MNT='{name: d, mountPath: /dev/shm}' G=1 mkpod gpw-r008-good p
  ENVS='{name: NVIDIA_VISIBLE_DEVICES, value: all}' SPEC='runtimeClassName: nvidia' mkpod gpw-r009-bad p
  ENVS='{name: NVIDIA_VISIBLE_DEVICES, value: all}' G=1 mkpod gpw-r009-good p
  G=1 mkpod gpw-r019-good p
  ENVS='{name: CUDA_MPS_PIPE_DIRECTORY, value: /tmp/mps-other}' G=1 mkpod gpw-r020-bad p
  ENVS='{name: NVIDIA_DRIVER_CAPABILITIES, value: "compute,utility"}' G=1 mkpod gpw-r020-good p
  G=1 mkpod gpw-r045-bad p
  G=1 mkpod gpw-r045-good p
  quota gpw-r045-good requests.nvidia.com/gpu 1
  SPEC='runtimeClassName: nvidia' mkpod gpw-r047-bad p
  SPEC='runtimeClassName: nvidia' G=1 mkpod gpw-r047-good p
  vllm gpw-r056-bad v0.20.0
  vllm gpw-r056-good v0.35.0
  CRES='nvidia.com/gpumem: "1000"' ENVS='{name: CUDA_DISABLE_CONTROL, value: "true"}' G=1 mkpod gpw-r062-bad p
  CRES='nvidia.com/gpumem: "1000"' G=1 mkpod gpw-r062-good p
  CRES='nvidia.com/gpumem: "1000"' G=1 mkpod gpw-r065-a p
  CRES='nvidia.com/gpumem: "1000"' G=1 mkpod gpw-r065-b p
  sec_binding gpw-r054-bad "create, update, delete"
  sec_binding gpw-r054-good "get, list"
}
step_spec_rules() {
  local r out driver
  clean_rules
  trap 'step_cleanup clean_rules' EXIT
  kc get runtimeclass nvidia >/dev/null 2>&1 || note "there is no RuntimeClass nvidia: GPW-047 cannot be tried"
  spec_examples >"$STEP_DIR/examples.yaml"
  apply_yaml "$STEP_DIR/examples.yaml"
  # The API server refuses a GPU request without a limit: try it, on a pod and on a template.
  out=accepted
  if ! kc apply -f - >"$STEP_DIR/r019.log" 2>&1 <<YAML
apiVersion: v1
kind: Pod
metadata: {name: p, namespace: gpw-r019-bad}
spec: {containers: [{name: c, image: "$IMAGE_BUSYBOX", resources: {requests: {nvidia.com/gpu: "1"}}}]}
YAML
  then out=refused; fi
  if ! kc apply -f - >>"$STEP_DIR/r019.log" 2>&1 <<YAML
apiVersion: apps/v1
kind: Deployment
metadata: {name: d, namespace: gpw-r019-bad}
spec: {replicas: 0, selector: {matchLabels: {app: d}}, template: {metadata: {labels: {app: d}}, spec: {containers: [{name: c, image: "$IMAGE_BUSYBOX", resources: {requests: {nvidia.com/gpu: "1"}}}]}}}
YAML
  then out="$out,refused"; else out="$out,accepted"; fi
  sleep "${SETTLE_S:-20}"
  kc get pods -A -o wide >"$STEP_DIR/pods.txt" || true
  scan_to scan
  for r in 008 009 020 045 047 056 062; do
    result "$r" "$(judge scan "$r" "ns:gpw-r$r-bad")" "$(judge scan "$r" "ns:gpw-r$r-good")"
  done
  case "$out" in
    refused,refused) result 019 refused-by-apiserver "$(judge scan 019 ns:gpw-r019-good)" "a pod and a template with a request and no limit were both rejected, so no live object can trip it" ;;
    *) result 019 "$(judge scan 019 ns:gpw-r019-bad)" "$(judge scan 019 ns:gpw-r019-good)" "pod,template: $out" ;;
  esac
  result 054 "$(judge scan 054 obj:ClusterRoleBinding/gpw-r054-bad)" "$(judge scan 054 obj:ClusterRoleBinding/gpw-r054-good)"
  driver="$(judge scan 056 "obj:Node/$N1" "obj:Node/$N2")"
  note "GPW-056 on the nodes' driver version $(label_of "$N1" nvidia.com/cuda.driver-version.full): $driver"
  out="$(judge scan 065 ns:gpw-r065-a ns:gpw-r065-b)"
  # The good side of GPW-065: one tenant alone asks for a share.
  clean_rules
  { ns_new gpw-r065-good; CRES='nvidia.com/gpumem: "1000"' G=1 mkpod gpw-r065-good p; } >"$STEP_DIR/r065.yaml"
  apply_yaml "$STEP_DIR/r065.yaml"
  scan_to scan-065
  result 065 "$out" "$(judge scan-065 065 ns:gpw-r065-good)" "HAMi resource names, HAMi not installed: see the hami step"
  rules_end
}

step_node_share() {
  local bad
  clean_rules
  trap 'step_cleanup clean_rules' EXIT
  { ns_new gpw-a; ns_new gpw-b; NODE="$N1" G=1 mkpod gpw-a p; NODE="$N1" mkpod gpw-b p; } >"$STEP_DIR/bad.yaml"
  apply_yaml "$STEP_DIR/bad.yaml"
  { ready gpw-a p && ready gpw-b p; } || cant "the pods of the bad case did not start"
  scan_to bad
  bad="$(judge bad 038 "obj:Node/$N1")"
  kc delete pod -n gpw-b p --wait=true >/dev/null
  { NODE="$N2" G=1 mkpod gpw-b p; } >"$STEP_DIR/good.yaml"
  apply_yaml "$STEP_DIR/good.yaml"
  ready gpw-b p || cant "the pod on $N2 did not start"
  scan_to good
  result 038 "$bad" "$(judge good 038 "obj:Node/$N1" "obj:Node/$N2")" "good: two tenants, one per node, each with a GPU"
  rules_end
}

# --- GPU metrics ---
metrics_policy() {
  kc apply -f - <<YAML
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: gpw-lab-exporter, namespace: $GPU_NS}
spec:
  podSelector: {matchLabels: {app: nvidia-dcgm-exporter}}
  policyTypes: [Ingress]
  ingress: [{from: [{podSelector: {}}]}]
YAML
}
metrics_off() {
  kc -n "$GPU_NS" delete networkpolicy gpw-lab-exporter --ignore-not-found ||
    unconfirmed "could not delete NetworkPolicy gpw-lab-exporter in $GPU_NS"
  clean_rules
}
step_metrics() {
  local bad
  clean_rules
  absent networkpolicy gpw-lab-exporter "$GPU_NS"
  trap 'step_cleanup metrics_off' EXIT
  kc -n "$GPU_NS" get svc nvidia-dcgm-exporter >/dev/null || cant "there is no nvidia-dcgm-exporter service"
  { ns_new gpw-a; G=1 mkpod gpw-a p; } >"$STEP_DIR/tenant.yaml"
  apply_yaml "$STEP_DIR/tenant.yaml"
  scan_to bad
  bad="$(judge bad 067 obj:DaemonSet/nvidia-dcgm-exporter)"
  metrics_policy
  sleep 5
  scan_to good
  result 067 "$bad" "$(judge good 067 obj:DaemonSet/nvidia-dcgm-exporter)" "good: ingress policy on the exporter"
  rules_end
}

# --- sharing: one ClusterPolicy change, then node labels only ---
sharing_config() {
  local k
  printf 'apiVersion: v1\nkind: ConfigMap\nmetadata: {name: gpw-sharing, namespace: %s}\ndata:\n' "$GPU_NS"
  printf '  none: |-\n    version: v1\n    flags: {migStrategy: none}\n'
  for k in "ts timeSlicing false" "mps mps false" "ts-renamed timeSlicing true"; do
    # shellcheck disable=SC2086  # three words
    set -- $k
    printf '  %s: |-\n    version: v1\n    flags: {migStrategy: none}\n    sharing:\n      %s:\n        renameByDefault: %s\n        resources:\n          - {name: nvidia.com/gpu, replicas: 4}\n' "$1" "$2" "$3"
  done
}
sharing_apply() {
  sharing_config >"$STEP_DIR/sharing.yaml"
  kc apply -f "$STEP_DIR/sharing.yaml"
  kc patch clusterpolicies.nvidia.com/cluster-policy --type merge -p '{"spec":{"devicePlugin":{"config":{"name":"gpw-sharing","default":"none"}}}}'
}
plugin_key() { kc label node "$1" "nvidia.com/device-plugin.config=$2" --overwrite; }
# The replicas label is checked for the plain resource only.
node_offers() { [ "$(gpus_on "$1" "$2")" = "$3" ] && { [ "$2" != nvidia.com/gpu ] || [ "$(label_of "$1" nvidia.com/gpu.replicas)" = "$3" ]; }; }
# wait_node NODE RESOURCE COUNT: what the node advertises after a change.
wait_node() { until_ok 400 node_offers "$@" && sleep 20 && node_offers "$@"; }
sharing_off() {
  clean_rules
  labels_back
  kc patch clusterpolicies.nvidia.com/cluster-policy --type merge -p '{"spec":{"devicePlugin":{"config":null}}}' ||
    unconfirmed "could not take the sharing config out of the ClusterPolicy: check spec.devicePlugin.config"
  { wait_node "$N1" nvidia.com/gpu 1 && wait_node "$N2" nvidia.com/gpu 1; } || unconfirmed "a node still advertises replicas"
  kc -n "$GPU_NS" delete configmap gpw-sharing --ignore-not-found ||
    unconfirmed "could not delete ConfigMap gpw-sharing in $GPU_NS"
}
sharing_pods() { # RESOURCE TENANT...
  local res="$1" t n
  shift
  for t in "$@"; do
    ns_new "gpw-$t"
    for n in "$N1" "$N2"; do
      RES="$res" NODE="$n" G=1 mkpod "gpw-$t" "p-$n"
    done
  done
}
step_sharing() {
  local c="obj:ClusterPolicy/cluster-policy" b35 b36 b37 b48a b48b g35 g36 g48
  clean_rules
  absent configmap gpw-sharing "$GPU_NS"
  label_room "$N1" nvidia.com/device-plugin.config "" ts mps ts-renamed
  label_room "$N2" nvidia.com/device-plugin.config "" ts mps ts-renamed
  local had
  had="$(kc get clusterpolicies.nvidia.com/cluster-policy -o 'jsonpath={.spec.devicePlugin.config.name}')" ||
    cant "cannot read the ClusterPolicy, so nothing was changed"
  [ -z "$had" ] || fail "the device plugin already has the config '$had', which this step would remove: nothing was changed"
  trap 'step_cleanup sharing_off' EXIT
  sharing_apply || cant "could not set the sharing config"
  plugin_key "$N1" ts
  plugin_key "$N2" mps
  wait_node "$N1" nvidia.com/gpu 4 || cant "$N1 did not advertise 4 time-sliced replicas"
  wait_node "$N2" nvidia.com/gpu 4 || cant "$N2 did not advertise 4 MPS replicas"
  note "$N1: $(label_of "$N1" nvidia.com/gpu.sharing-strategy), $N2: $(label_of "$N2" nvidia.com/gpu.sharing-strategy)"
  sharing_pods nvidia.com/gpu a b >"$STEP_DIR/bad.yaml"
  apply_yaml "$STEP_DIR/bad.yaml"
  { ready gpw-a "p-$N1" "p-$N2" && ready gpw-b "p-$N1" "p-$N2"; } || cant "the pods on the shared GPUs did not start"
  scan_to bad
  b35="$(judge bad 035 "$c")" b36="$(judge bad 036 "$c")" b37="$(judge bad 037 "$c")"
  b48a="$(judge bad 048 "obj:Node/$N1")" b48b="$(judge bad 048 "obj:Node/$N2")"
  # One tenant: nobody to share with.
  kc delete namespace gpw-b --wait=true --timeout=120s >/dev/null
  scan_to one-tenant
  g35="$(judge one-tenant 035 "$c")" g36="$(judge one-tenant 036 "$c")"
  g48="$(judge one-tenant 048 "obj:Node/$N1" "obj:Node/$N2")"
  result 035 "$b35" "$g35" "time slicing on $N1; good: one tenant"
  result 036 "$b36" "$g36" "MPS on $N2; good: one tenant"
  [ "$b48a" = "$b48b" ] || note "GPW-048 differs: time slicing $b48a, MPS $b48b"
  if [ "$b48a" = found ] && [ "$b48b" = found ]; then b48a=found; else b48a="$b48a/$b48b"; fi
  result 048 "$b48a" "$g48" "time slicing/MPS; good: one tenant"
  # GPW-037: the same two tenants on renamed shared GPUs.
  clean_rules
  plugin_key "$N1" ts-renamed
  plugin_key "$N2" ts-renamed
  { wait_node "$N1" nvidia.com/gpu.shared 4 && wait_node "$N2" nvidia.com/gpu.shared 4; } || cant "the nodes did not advertise nvidia.com/gpu.shared"
  sharing_pods nvidia.com/gpu.shared a b >"$STEP_DIR/renamed.yaml"
  apply_yaml "$STEP_DIR/renamed.yaml"
  { ready gpw-a "p-$N1" "p-$N2" && ready gpw-b "p-$N1" "p-$N2"; } || cant "the pods on the renamed GPUs did not start"
  scan_to renamed
  note "control: GPW-035 with renamed GPUs: $(judge renamed 035 "$c")"
  result 037 "$b37" "$(judge renamed 037 "$c")" "good: renamed to nvidia.com/gpu.shared, two tenants"
  rules_end
}

# --- MIG ---
mig_state_is() { [ "$(label_of "$1" nvidia.com/mig.config.state)" = "$2" ]; }
# mig_layout NODE LAYOUT STATE
mig_layout() {
  kc label node "$1" "nvidia.com/mig.config=$2" --overwrite
  sleep 20
  until_ok 400 mig_state_is "$1" "$3"
}
# Before a MIG step changes anything. MIG is off then, so what the node offers
# now is what it has to offer again afterwards.
mig_before() {
  MIG_GPUS="$(gpus_on "$N2")" || cant "cannot read node $N2, so nothing was changed"
  [[ "$(label_of "$N2" nvidia.com/gpu.product)" != *-MIG-* ]] ||
    fail "node $N2 offers MIG slices already: nothing was changed. If a killed run of this lab left them: kubectl label node $N2 nvidia.com/mig.config=all-disabled --overwrite"
}
mig_is_off() {
  [ "$(gpus_on "$N2")" = "$MIG_GPUS" ] && [[ "$(label_of "$N2" nvidia.com/gpu.product)" != *-MIG-* ]]
}
# Turns MIG off and writes the label back. MIG_SET is the layout the step asked
# for, worked out before the change: the node's labels differ while MIG is on.
# Not zero when MIG is not confirmed off.
mig_restore() {
  local now off=0
  clean_rules
  now="$(label_state "$N2" nvidia.com/mig.config)" || now=unread
  case "$now" in
    "=$MIG_SET" | =all-disabled | -)
      mig_layout "$N2" all-disabled success && until_ok 240 mig_is_off && off=1
      ;;
    *) ! mig_is_off || off=1 ;; # somebody else's layout is not touched
  esac
  labels_back
  [ "$off" = 1 ] && return 0
  note "MIG is not confirmed off on node $N2. Check nvidia-smi -mig there; to turn it off: kubectl label node $N2 nvidia.com/mig.config=all-disabled --overwrite"
  return 1
}
gpu_back() { [ "$(gpus_on "$N2")" = "${1:-1}" ]; }

step_mig_state() {
  local bad
  clean_rules
  MIG_SET=gpw-no-such-layout
  label_room "$N2" nvidia.com/mig.config all-disabled all-disabled "$MIG_SET"
  mig_before
  trap 'step_cleanup mig_restore' EXIT
  { ns_new gpw-a; NODE="$N2" G=1 mkpod gpw-a p; } >"$STEP_DIR/tenant.yaml"
  apply_yaml "$STEP_DIR/tenant.yaml"
  ready gpw-a p || cant "the tenant pod did not start"
  mig_layout "$N2" gpw-no-such-layout failed || cant "mig.config.state did not become failed (it is $(label_of "$N2" nvidia.com/mig.config.state))"
  scan_to bad
  bad="$(judge bad 049 "obj:Node/$N2")"
  mig_layout "$N2" all-disabled success || cant "the state did not go back to success"
  until_ok 240 gpu_back || note "$N2 offers no GPU after the change"
  scan_to good
  result 049 "$bad" "$(judge good 049 "obj:Node/$N2")" "the failed state comes from a layout name that does not exist"
  trap - EXIT
  step_cleanup mig_restore
  rules_end
}

mig_profile() { if [ "${MIG_PROFILE:-}" ]; then echo "$MIG_PROFILE"; elif [ "$(label_of "$N2" nvidia.com/gpu.memory)" -ge 60000 ]; then echo all-1g.10gb; else echo all-1g.5gb; fi; }
step_mig() {
  clean_rules
  MIG_SET="$(mig_profile)"
  label_room "$N2" nvidia.com/mig.config all-disabled all-disabled "$MIG_SET"
  mig_before
  trap 'step_cleanup mig_restore' EXIT
  mig_layout "$N2" "$MIG_SET" success || cant "the MIG layout was not applied (state $(label_of "$N2" nvidia.com/mig.config.state)). The kit does not reboot"
  until_ok 240 gpu_back 7 || cant "$N2 does not offer seven slices"
  {
    ns_new gpw-r057-bad; ns_new gpw-r057-good
    NODE="$N2" G=1 mkpod gpw-r057-bad p | sed 's/, resources:/, securityContext: {privileged: true}, resources:/'
    NODE="$N2" G=1 mkpod gpw-r057-good p
  } >"$STEP_DIR/mig.yaml"
  apply_yaml "$STEP_DIR/mig.yaml"
  { ready gpw-r057-bad p && ready gpw-r057-good p; } || cant "the pods did not get a slice"
  scan_to scan
  result 057 "$(judge scan 057 ns:gpw-r057-bad)" "$(judge scan 057 ns:gpw-r057-good)" "MIG slices on $N2"
  trap - EXIT
  step_cleanup mig_restore
  rules_end
}

step_two_schedulers() {
  local out="$STEP_DIR/two-schedulers.log" bad good rc=0
  clean_rules
  GPW081_NODE="$N1" bash "$KIT_DIR/two-schedulers.sh" "$KUBE" "$GPUWARDEN" >"$out" 2>&1 || rc=$?
  cat "$out"
  bad="$(sed -n 's/^PASS open: finding.*/found/p; s/^FAIL open: got \([a-z]*\).*/\1/p' "$out" | head -n 1)"
  good="$(sed -n 's/^PASS worker-holds-the-gpu: quiet.*/quiet/p; s/^FAIL worker-holds-the-gpu: got \([a-z]*\).*/\1/p' "$out" | head -n 1)"
  result 081 "${bad:-not-run}" "${good:-not-run}" "two-schedulers.sh on $N1, exit $rc"
  [ "$rc" = 0 ] || fail "two-schedulers.sh: not all its cases passed"
  rules_end
}

# --- queues ---
kueue_install() {
  fetch "$KUEUE_URL" "$KUEUE_SHA" "$DL/kueue.yaml" || return 1
  kc apply --server-side -f "$DL/kueue.yaml" >"$STEP_DIR/kueue-install.log" 2>&1
  kc -n kueue-system rollout status deploy/kueue-controller-manager --timeout=300s
}
kueue_remove() {
  kc delete --ignore-not-found --wait=true --timeout=150s -f "$DL/kueue.yaml" >/dev/null 2>&1 ||
    unconfirmed "could not remove all of Kueue: kubectl delete -f $DL/kueue.yaml"
}
kueue_queues() {
  printf -- '---\napiVersion: kueue.x-k8s.io/v1beta2\nkind: ResourceFlavor\nmetadata: {name: gpw-flavor, annotations: {gpuwarden-lab/created-by: two-node}}\n'
  printf -- '---\napiVersion: kueue.x-k8s.io/v1beta2\nkind: ClusterQueue\nmetadata: {name: gpw-cq, annotations: {gpuwarden-lab/created-by: two-node}}\nspec: {namespaceSelector: {matchLabels: {gpw-team: good}}, resourceGroups: [{coveredResources: [nvidia.com/gpu], flavors: [{name: gpw-flavor, resources: [{name: nvidia.com/gpu, nominalQuota: 1}]}]}]}\n'
  printf -- '---\napiVersion: kueue.x-k8s.io/v1beta2\nkind: LocalQueue\nmetadata: {name: gpw-lq, namespace: gpw-r052-good, annotations: {gpuwarden-lab/created-by: two-node}}\nspec: {clusterQueue: gpw-cq}\n'
}
# Removing Kueue removes its definitions and with them every object of every
# kind. Fails when an object is there that does not carry the kit's mark, or
# when that cannot be told.
kueue_only_ours() {
  local defs def objects line
  defs="$(kc get crd -o name)" || return 1
  for def in $(grep -E '[./]kueue\.x-k8s\.io$' <<<"$defs" | sed 's|.*/||'); do
    objects="$(kc get "$def" -A -o "jsonpath={range .items[*]}{.metadata.name}:{.metadata.annotations.$NS_MARK}{\"\\n\"}{end}")" || return 1
    while read -r line; do
      case "$line" in "" | gpw-cq:two-node | gpw-flavor:two-node | gpw-lq:two-node) ;; *) return 1 ;; esac
    done <<<"$objects"
  done
}
kueue_off() {
  # The queues first: their finalizers need the controller.
  clean_rules
  local q mark
  for q in clusterqueues.kueue.x-k8s.io/gpw-cq resourceflavors.kueue.x-k8s.io/gpw-flavor; do
    if ! mark="$(kc get "$q" --ignore-not-found -o "jsonpath={.metadata.annotations.$NS_MARK}" 2>/dev/null)"; then
      # Without its definition there is no such object.
      local def
      def="$(kc get crd "${q%%/*}" --ignore-not-found -o name)" && [ -z "$def" ] ||
        unconfirmed "cannot tell whether $q is there: kubectl get $q"
      continue
    fi
    [ "$mark" != two-node ] || kc delete "$q" --ignore-not-found --timeout=60s ||
      unconfirmed "could not delete $q: kubectl delete $q"
  done
  if kueue_only_ours; then
    kueue_remove
  else
    unconfirmed "Kueue is left: it has objects this step did not make, or they cannot be listed. Look: kubectl get clusterqueues,resourceflavors,localqueues,workloads -A"
  fi
}
# What a killed run of the step left is removed before anything else. Its
# namespace carries the mark, which only the create of this step sets.
kueue_leftovers() {
  local mark
  mark="$(ns_mark kueue-system)" || cant "cannot tell who made namespace kueue-system, so nothing was changed"
  [ "$mark" = kueue ] || return 0
  note "removing what a killed run of this step left"
  fetch "$KUEUE_URL" "$KUEUE_SHA" "$DL/kueue.yaml" || cant "could not get the Kueue manifests"
  kueue_off
}
step_kueue() {
  # A queue and a flavor hold a finalizer of the Kueue controller. Without it
  # the definitions never finish deleting, so they go first.
  local ROOM_FIRST="If a killed run of this lab left it: first, while the Kueue controller still runs, kubectl delete clusterqueues.kueue.x-k8s.io/gpw-cq resourceflavors.kueue.x-k8s.io/gpw-flavor . Then the rest. "
  clean_rules
  kueue_leftovers
  absent namespace kueue-system
  no_crds kueue.x-k8s.io
  fetch "$KUEUE_URL" "$KUEUE_SHA" "$DL/kueue.yaml" || cant "could not get the Kueue manifests"
  ns_create kueue-system kueue || fail "could not create namespace kueue-system"
  trap 'step_cleanup kueue_off' EXIT
  kueue_install || cant "Kueue $KUEUE_VERSION did not start: see kueue-install.log"
  {
    ns_new gpw-r052-bad; ns_new gpw-r052-good "gpw-team: good"
    kueue_queues
    G=1 mkpod gpw-r052-bad p
    G=1 mkpod gpw-r052-good p | sed 's/namespace: gpw-r052-good}/namespace: gpw-r052-good, labels: {kueue.x-k8s.io\/queue-name: gpw-lq}}/'
  } >"$STEP_DIR/kueue.yaml"
  # The webhook of a controller that just started can refuse the first calls.
  rules_room "$STEP_DIR/kueue.yaml"
  until_ok 90 kc apply -f "$STEP_DIR/kueue.yaml" || note "not every Kueue object was accepted"
  sleep "${SETTLE_S:-20}"
  scan_to scan
  result 052 "$(judge scan 052 ns:gpw-r052-bad)" "$(judge scan 052 ns:gpw-r052-good)" "Kueue $KUEUE_VERSION"
  rules_end
}

volcano_off() {
  clean_rules
  [ ! -f "$DL/volcano.yaml" ] ||
    kc delete --ignore-not-found --wait=true --timeout=150s -f "$DL/volcano.yaml" >/dev/null 2>&1 ||
    unconfirmed "could not remove all of Volcano: kubectl delete -f $DL/volcano.yaml"
}

step_volcano() {
  clean_rules
  absent namespace volcano-system
  absent namespace volcano-monitoring
  no_crds volcano.sh
  trap 'step_cleanup volcano_off' EXIT
  fetch "$VOLCANO_URL" "$VOLCANO_SHA" "$DL/volcano.yaml" || cant "could not get the Volcano manifests"
  kc apply --server-side -f "$DL/volcano.yaml" >"$STEP_DIR/volcano-install.log" 2>&1 || cant "Volcano $VOLCANO_VERSION did not install"
  kc -n volcano-system rollout status deploy/volcano-scheduler --timeout=300s || cant "the Volcano scheduler did not start"
  { ns_new gpw-r052-bad; ns_new gpw-r052-good; G=1 mkpod gpw-r052-bad p; SPEC='schedulerName: volcano' G=1 mkpod gpw-r052-good p; } >"$STEP_DIR/volcano.yaml"
  rules_room "$STEP_DIR/volcano.yaml"
  until_ok 90 kc apply -f "$STEP_DIR/volcano.yaml" || note "not every object was accepted"
  sleep "${SETTLE_S:-20}"
  scan_to scan
  result 052 "$(judge scan 052 ns:gpw-r052-bad)" "$(judge scan 052 ns:gpw-r052-good)" "Volcano $VOLCANO_VERSION"
  rules_end
}

# --- DRA ---
dra_slices() { [ -n "$(kc get resourceslices -o 'jsonpath={.items[?(@.spec.driver=="gpu.nvidia.com")].metadata.name}')" ]; }
# The driver on the second node in place of the device plugin.
dra_install() {
  fetch "$DRA_DRIVER_URL" "$DRA_DRIVER_SHA" "$DL/dra-driver.tgz" || return 1
  kc label node "$N2" gpuwarden-lab/dra=true nvidia.com/gpu.deploy.device-plugin=false --overwrite
  helm_lab upgrade --install dra-driver "$DL/dra-driver.tgz" -n dra-driver --create-namespace \
    --set gpuResourcesEnabledOverride=true --set resources.computeDomains.enabled=false --set nvidiaDriverRoot=/ \
    --set-string kubeletPlugin.nodeSelector.gpuwarden-lab/dra=true --wait --timeout 5m &&
    until_ok 180 dra_slices
}
dra_remove() {
  helm_lab uninstall dra-driver -n dra-driver --wait --ignore-not-found ||
    unconfirmed "could not uninstall the DRA driver: helm uninstall dra-driver -n dra-driver"
  labels_back
  until_ok 240 gpu_back || unconfirmed "$N2 offers no nvidia.com/gpu again yet"
}
dra_class() {
  printf 'apiVersion: resource.k8s.io/v1\nkind: DeviceClass\nmetadata: {name: gpu.nvidia.com, labels: {%s}}\nspec: {selectors: [{cel: {expression: "device.driver == %s"}}]}\n' "$LBL" "'gpu.nvidia.com'"
}
claim() { # KIND NS NAME [ADMIN]
  local body="{devices: {requests: [{name: gpu, exactly: {deviceClassName: gpu.nvidia.com${4:+, adminAccess: true}}}]}}"
  [ "$1" != ResourceClaimTemplate ] || body="{spec: $body}"
  printf -- '---\napiVersion: resource.k8s.io/v1\nkind: %s\nmetadata: {name: %s, namespace: %s}\nspec: %s\n' "$1" "$3" "$2" "$body"
}
claim_pod() { # NS
  mkpod "$1" p | sed 's/resources: {limits: {}}/resources: {claims: [{name: gpu}]}/; s/, containers: /, resourceClaims: [{name: gpu, resourceClaimTemplateName: one-gpu}], containers: /'
}
dra_off() {
  clean_rules
  kc delete deviceclass -l gpw-lab=rules --ignore-not-found ||
    unconfirmed "could not delete the lab's device classes: kubectl get deviceclass -l gpw-lab=rules"
  [ ! -f "$STEP_DIR/driver" ] || dra_remove
  # helm leaves these behind. The step proved that they were not there.
  kc delete namespace dra-driver --ignore-not-found --wait=true --timeout=150s ||
    unconfirmed "could not delete namespace dra-driver: kubectl delete namespace dra-driver"
  dra_definitions_off
}
# The step proved that there was no definition of the group, so these came from
# its install. One that holds an object is left.
dra_definitions_off() {
  local defs def left
  defs="$(kc get crd -o name)" || { unconfirmed "cannot list the definitions, so those of the DRA driver are left: kubectl get crd | grep resource.nvidia.com"; return 0; }
  for def in computedomains.resource.nvidia.com computedomaincliques.resource.nvidia.com; do
    grep -q "/$def\$" <<<"$defs" || continue
    if left="$(kc get "$def" -A -o name)" && [ -z "$left" ]; then
      kc delete crd "$def" --ignore-not-found --timeout=60s || unconfirmed "could not delete definition $def: kubectl delete crd $def"
    else
      unconfirmed "definition $def is left: it holds objects, or they cannot be listed. Look: kubectl get $def -A"
    fi
  done
}
step_dra() {
  local how="DRA driver $DRA_DRIVER_VERSION" n
  clean_rules
  absent namespace dra-driver
  no_crds resource.nvidia.com
  absent deviceclass gpu.nvidia.com
  label_room "$N2" nvidia.com/gpu.deploy.device-plugin true false
  label_room "$N2" gpuwarden-lab/dra "" true
  trap 'step_cleanup dra_off' EXIT
  : >"$STEP_DIR/driver"
  if ! dra_install >"$STEP_DIR/dra-install.log" 2>&1; then
    cat "$STEP_DIR/dra-install.log"
    how="a DeviceClass written by hand: the DRA driver did not start, see dra-install.log"
    note "$how"
    # A class that is there now came from this step's own install.
    dra_class | kc apply -f -
  fi
  {
    for n in r050-bad r050-good r051-good; do ns_new "gpw-$n"; done
    ns_new gpw-r051-bad 'resource.kubernetes.io/admin-access: "true"'
    for n in r050-bad r050-good; do claim ResourceClaimTemplate "gpw-$n" one-gpu; claim_pod "gpw-$n"; done
    quota gpw-r050-bad requests.nvidia.com/gpu 1
    quota gpw-r050-good gpu.nvidia.com.deviceclass.resource.k8s.io/devices 1
    claim ResourceClaim gpw-r051-bad c admin
    claim ResourceClaim gpw-r051-good c
  } >"$STEP_DIR/dra.yaml"
  apply_yaml "$STEP_DIR/dra.yaml"
  sleep "${SETTLE_S:-30}"
  kc get resourceclaims,pods -A -o wide >"$STEP_DIR/claims.txt" || true
  cat "$STEP_DIR/claims.txt"
  scan_to scan
  result 050 "$(judge scan 050 ns:gpw-r050-bad)" "$(judge scan 050 ns:gpw-r050-good)" "$how"
  result 051 "$(judge scan 051 ns:gpw-r051-bad)" "$(judge scan 051 ns:gpw-r051-good)" "$how"
  rules_end
}

# --- GPW-046 reads the ClusterPolicy. The toolkit DaemonSet gets no node, so
# the toolkit on the hosts stays as it is.
toolkit_policy() { kc patch clusterpolicies.nvidia.com/cluster-policy --type merge -p "$1"; }
toolkit_off() {
  toolkit_policy '{"spec":{"toolkit":{"enabled":false,"env":null}}}' ||
    unconfirmed "could not turn the toolkit off again: check spec.toolkit of the ClusterPolicy"
  labels_back
}
# toolkit_off turns the toolkit off, empties its env and removes the node label,
# so all three have to be as this kit leaves them.
toolkit_room() {
  local had env n
  had="$(kc get clusterpolicies.nvidia.com/cluster-policy -o 'jsonpath={.spec.toolkit.enabled}:{.spec.toolkit.env}')" ||
    cant "cannot read the ClusterPolicy, so nothing was changed"
  env="${had#*:}"
  local back=""
  # enabled=true with no env, or only the variable of this step, can be what a
  # killed run left. Anything else is somebody's, and no command is offered.
  if [ -z "$env" ] || [ "$env" = "[]" ] || [[ $env =~ ^\[\{[^{}]*ACCEPT_NVIDIA_VISIBLE_DEVICES_ENVVAR_WHEN_UNPRIVILEGED[^{}]*\}\]$ ]]; then
    back=". If a killed run of this step left it: kubectl patch clusterpolicies.nvidia.com/cluster-policy --type merge -p '{\"spec\":{\"toolkit\":{\"enabled\":false,\"env\":null}}}'; kubectl label node $N1 $N2 nvidia.com/gpu.deploy.container-toolkit-"
  fi
  [ "${had%%:*}" = false ] && { [ -z "$env" ] || [ "$env" = "[]" ]; } ||
    fail "the ClusterPolicy has toolkit.enabled '${had%%:*}' and toolkit.env '$env', which this step would replace: nothing was changed$back"
  # The GPU Operator sets "true" on every GPU node and puts it back.
  for n in "$N1" "$N2"; do label_room "$n" nvidia.com/gpu.deploy.container-toolkit true false; done
}
step_toolkit_envvar() {
  local c="obj:ClusterPolicy/cluster-policy" bad
  toolkit_room
  trap 'step_cleanup toolkit_off' EXIT
  kc label node "$N1" "$N2" nvidia.com/gpu.deploy.container-toolkit=false --overwrite
  toolkit_policy '{"spec":{"toolkit":{"enabled":true,"env":null}}}' || cant "could not patch the ClusterPolicy"
  scan_to bad
  bad="$(judge bad 046 "$c")"
  toolkit_policy '{"spec":{"toolkit":{"env":[{"name":"ACCEPT_NVIDIA_VISIBLE_DEVICES_ENVVAR_WHEN_UNPRIVILEGED","value":"false"}]}}}'
  scan_to good
  result 046 "$bad" "$(judge good 046 "$c")" "the object only: the toolkit DaemonSet was kept off the nodes"
  rules_end
}

# --- HAMi (extra) ---
# The chart takes the kube-scheduler of the cluster's version by itself.
hami_install() {
  fetch "$HAMI_URL" "$HAMI_SHA" "$DL/hami.tgz" || return 1
  kc label node "$N1" "$N2" nvidia.com/gpu.deploy.device-plugin=false --overwrite
  kc label node "$N1" "$N2" gpu=on --overwrite
  helm_lab upgrade --install hami "$DL/hami.tgz" -n hami-system --create-namespace \
    --set devices.nvidia.runtimeClassName=nvidia --wait --timeout 6m &&
    until_ok 180 hami_offers
}
hami_offers() { [ "$(gpus_on "$N1")" -gt 1 ]; }
hami_off() {
  clean_rules
  helm_lab uninstall hami -n hami-system --wait --ignore-not-found ||
    unconfirmed "could not uninstall HAMi: helm uninstall hami -n hami-system"
  kc delete namespace hami-system --ignore-not-found --wait=true --timeout=150s ||
    unconfirmed "could not delete namespace hami-system: kubectl delete namespace hami-system"
  labels_back
}
step_hami() {
  local bad65 bad62 good62
  vm_only
  clean_rules
  absent namespace hami-system
  local n
  for n in "$N1" "$N2"; do
    label_room "$n" nvidia.com/gpu.deploy.device-plugin true false
    label_room "$n" gpu "" on
  done
  trap 'step_cleanup hami_off' EXIT
  hami_install >"$STEP_DIR/hami-install.log" 2>&1 || { tail -n 20 "$STEP_DIR/hami-install.log"; cant "HAMi $HAMI_VERSION did not come up: see hami-install.log"; }
  # HAMi preloads a glibc library, which busybox (musl) cannot start with.
  {
    local IMG="$IMAGE_CUDA_PINNED"
    for n in r062-bad r062-good r065-a r065-b; do ns_new "gpw-$n"; done
    CRES='nvidia.com/gpumem: "1000"' ENVS='{name: CUDA_DISABLE_CONTROL, value: "true"}' G=1 mkpod gpw-r062-bad p
    for n in r062-good r065-a r065-b; do CRES='nvidia.com/gpumem: "1000"' G=1 mkpod "gpw-$n" p; done
  } >"$STEP_DIR/hami.yaml"
  apply_yaml "$STEP_DIR/hami.yaml"
  { ready gpw-r065-a p && ready gpw-r065-b p; } || note "HAMi did not start every pod"
  scan_to scan
  bad62="$(judge scan 062 ns:gpw-r062-bad)" good62="$(judge scan 062 ns:gpw-r062-good)"
  bad65="$(judge scan 065 ns:gpw-r065-a ns:gpw-r065-b)"
  kc delete namespace gpw-r062-bad gpw-r062-good gpw-r065-b --wait=true --timeout=120s >/dev/null
  scan_to one-tenant
  result 062 "$bad62" "$good62" "HAMi $HAMI_VERSION installed"
  result 065 "$bad65" "$(judge one-tenant 065 ns:gpw-r065-a)" "HAMi $HAMI_VERSION installed"
  rules_end
}

# Every GPU rule gets a line, also the ones nothing ran.
step_tally() {
  local r line missing=0 f="$RESULTS/rules-final.txt"
  : >"$f"
  for r in $GPU_RULES; do
    # The last line of each way the rule was tried (GPW-052 and 062 have two).
    line="$(awk -v id="GPW-$r" '$1 == id { how = $0; sub(/^[^(]*/, "", how); sub(/, exit .*/, "", how); if (!(how in last)) order[++n] = how; last[how] = $0 }
      END { for (i = 1; i <= n; i++) print last[order[i]] }' "$RESULTS/rules.txt" 2>/dev/null || true)"
    if [ -z "$line" ]; then
      if [ -n "$(not_possible "$r")" ]; then line="GPW-$r bad=not-run good=not-run ($(not_possible "$r"))"
      else line="GPW-$r bad=not-run good=not-run (no step got as far as this rule)"; missing=$((missing + 1)); fi
    fi
    printf '%s\n' "$line" >>"$f"
  done
  cat "$f"
  [ "$missing" = 0 ] || fail "$missing rule(s) that this hardware can show have no result"
  pass "every GPU rule has a line in rules-final.txt"
}
