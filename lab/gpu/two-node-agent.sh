# shellcheck shell=bash
# The agent steps of two-node.sh: the DaemonSet on both nodes, an idle and a
# busy job on each, and the comparison. Source from two-node.sh.

JOB_S="${JOB_S:-210}"
JOB_NS_A=gpw-job-a
JOB_NS_B=gpw-job-b
# The exporter's own node only: the Service has internalTrafficPolicy Local.
AGENT_DCGM_URL="http://nvidia-dcgm-exporter.gpu-operator.svc:9400/metrics"

agent_import() { # TAR
  run k3s ctr -n k8s.io images import "$1" &&
    scp "${SSH_OPTS[@]}" -q "$1" "$LAB_PEER:/tmp/gpw-agent.tar" &&
    peer_node import /tmp/gpw-agent.tar && peer "rm -f /tmp/gpw-agent.tar"
}
agent_install() {
  local f dir="$STEP_DIR/manifests"
  agent_image "$STEP_DIR/agent.tar"
  agent_import "$STEP_DIR/agent.tar" || return 1
  rm -f "$STEP_DIR/agent.tar"
  mkdir -p "$dir"
  for f in "$REPO_ROOT"/deploy/agent/0*.yaml; do
    sed -E "s|image: ghcr.io/gustcol/gpuwarden:[^[:space:]]*|image: $AGENT_TAG|; s|--dcgm-url=.*|--dcgm-url=$AGENT_DCGM_URL|" "$f" >"$dir/$(basename "$f")"
  done
  kc apply -f "$dir" && kc -n gpuwarden-system rollout status ds/gpuwarden-agent --timeout=240s
}
agent_ready_nodes() { kc -n gpuwarden-system get ds gpuwarden-agent -o 'jsonpath={.status.numberReady}'; }

# job_yaml NS NAME NODE KIND
job_yaml() {
  local cmd="[sleep, \"$JOB_S\"]" image="$IMAGE_CUDA_PINNED" mnt="" spec=""
  if [ "$4" = busy ]; then
    cmd="[sh, -c, \"${BUSY_SH:-nvcc -O2 -o /tmp/spin /src/spin.cu && date -u +%FT%TZ && echo BUSY-START && exec /tmp/spin} $JOB_S\"]"
    mnt='{name: src, mountPath: /src}'
    spec='volumes: [{name: src, configMap: {name: spin}}]'
  fi
  IMG="${JOB_IMAGE:-$image}" CMD="$cmd" MNT="$mnt" SPEC="$spec" NODE="$3" G=1 mkpod "$1" "$2"
}
job_ended() { [ "$(kc get pod -n "$1" "$2" -o 'jsonpath={.status.phase}')" = Succeeded ]; }
# One JSON object for a job that has ended, from what the kubelet recorded.
job_record() { # NS NAME NODE KIND
  local busy=""
  [ "$4" != busy ] || busy="$(kc logs -n "$1" "$2" | grep -B1 '^BUSY-START' | head -n 1)"
  kc get pod -n "$1" "$2" -o json | python3 -I -c 'import json,sys
ns, pod, node, kind, busy = sys.argv[1:6]
t = json.load(sys.stdin)["status"]["containerStatuses"][0]["state"]["terminated"]
job = {"namespace": ns, "pod": pod, "node": node, "kind": kind, "gpuRequest": 1, "start": t["startedAt"], "end": t["finishedAt"]}
if busy.startswith("20"):
    job["busyStart"] = busy
print(json.dumps(job))' "$@" "$busy"
}
# run_phase NAME KIND_ON_N1 KIND_ON_N2
run_phase() {
  local ph="$1" k1="$2" k2="$3"
  { job_yaml "$JOB_NS_A" "$k1-$ph-n1" "$N1" "$k1"; job_yaml "$JOB_NS_B" "$k2-$ph-n2" "$N2" "$k2"; } >"$STEP_DIR/$ph.yaml"
  echo "$(date -u +%FT%TZ) $ph: $k1 on $N1, $k2 on $N2" | tee -a "$STEP_DIR/timeline.txt"
  kc apply -f "$STEP_DIR/$ph.yaml" || return 1
  until_ok $((JOB_S + 420)) job_ended "$JOB_NS_A" "$k1-$ph-n1" || return 1
  until_ok $((JOB_S + 120)) job_ended "$JOB_NS_B" "$k2-$ph-n2" || return 1
  job_record "$JOB_NS_A" "$k1-$ph-n1" "$N1" "$k1" >>"$STEP_DIR/jobs.jsonl" || return 1
  job_record "$JOB_NS_B" "$k2-$ph-n2" "$N2" "$k2" >>"$STEP_DIR/jobs.jsonl" || return 1
  echo "$(date -u +%FT%TZ) $ph ended" | tee -a "$STEP_DIR/timeline.txt"
}
# Only what carries the mark of this kit: the cluster may be someone's.
agent_off() {
  local ns mark
  for ns in gpuwarden-system "$JOB_NS_A" "$JOB_NS_B"; do
    if ! mark="$(ns_mark "$ns")"; then
      unconfirmed "cannot tell who made namespace $ns, so it is left. Look: kubectl get namespace $ns -o yaml. Delete it, if it is yours: kubectl delete namespace $ns"
      continue
    fi
    [ "$mark" = two-node ] || continue
    # The cluster role goes first: the marked namespace is the proof for it.
    [ "$ns" != gpuwarden-system ] || kc delete clusterrole,clusterrolebinding gpuwarden-agent --ignore-not-found >/dev/null ||
      { unconfirmed "could not delete the agent's cluster role, so its namespace is left: kubectl delete clusterrole,clusterrolebinding gpuwarden-agent"; continue; }
    kc delete namespace "$ns" --ignore-not-found --wait=true --timeout=150s >/dev/null ||
      unconfirmed "could not delete namespace $ns: kubectl delete namespace $ns"
  done
}
# Stops before anything is made when something is there that this kit did not
# make. What an earlier run of this step left is removed first.
agent_room() {
  local ns mark left
  for ns in gpuwarden-system "$JOB_NS_A" "$JOB_NS_B"; do
    mark="$(ns_mark "$ns")" || cant "cannot tell whether namespace $ns exists, so nothing was changed"
    [ -z "$mark" ] || [ "$mark" = two-node ] ||
      fail "namespace $ns exists already and this step did not make it, so nothing was changed. Look: kubectl get all -n $ns. Delete it, if it is yours: kubectl delete namespace $ns"
  done
  agent_off
  for ns in gpuwarden-system "$JOB_NS_A" "$JOB_NS_B"; do
    mark="$(ns_mark "$ns")" || cant "cannot tell whether namespace $ns exists"
    [ -z "$mark" ] || fail "namespace $ns of an earlier run is still there: kubectl delete namespace $ns"
  done
  left="$(kc get clusterrole,clusterrolebinding gpuwarden-agent --ignore-not-found -o name)" ||
    cant "cannot tell whether an agent is installed, so nothing was changed"
  [ -z "$left" ] ||
    fail "an agent is installed already ($(printf '%s' "$left" | tr '\n' ' ')), so nothing was changed. Delete it, if it is yours: kubectl delete clusterrole,clusterrolebinding gpuwarden-agent"
}
step_agent() {
  local ns pod n=0
  clean_rules
  agent_room
  trap 'step_cleanup agent_off' EXIT
  ns_create gpuwarden-system two-node || fail "could not create namespace gpuwarden-system"
  rm -f "$STEP_DIR/jobs.jsonl" "$RESULTS/agent-jobs.json" "$RESULTS/agent-telemetry.jsonl"
  agent_install >"$STEP_DIR/agent-install.log" 2>&1 || { tail -n 20 "$STEP_DIR/agent-install.log"; fail "the agent DaemonSet did not become ready"; }
  [ "$(agent_ready_nodes)" = 2 ] || fail "the agent runs on $(agent_ready_nodes) node(s), not on both GPU nodes"
  for ns in "$JOB_NS_A" "$JOB_NS_B"; do
    ns_create "$ns" two-node || fail "could not create namespace $ns"
    kc -n "$ns" create configmap spin --from-file="$KIT_DIR/spin.cu" >/dev/null
  done
  # Each node runs both kinds, and each namespace runs on both nodes.
  run_phase p1 idle busy || cant "the first pair of jobs did not finish"
  sleep "${GAP_S:-45}"
  run_phase p2 busy idle || cant "the second pair of jobs did not finish"
  sleep "${GAP_S:-45}"
  for pod in $(kc -n gpuwarden-system get pods -o 'jsonpath={.items[*].metadata.name}'); do
    kc -n gpuwarden-system logs "$pod" >"$STEP_DIR/$pod.log" || cant "could not read the log of $pod"
    grep '^{' "$STEP_DIR/$pod.log" >>"$RESULTS/agent-telemetry.jsonl" || note "$pod wrote no records"
    n=$((n + 1))
  done
  python3 -I -c 'import json,sys
print(json.dumps([json.loads(l) for l in open(sys.argv[1])], indent=1))' "$STEP_DIR/jobs.jsonl" >"$RESULTS/agent-jobs.json"
  cat "$RESULTS/agent-jobs.json"
  pass "agent on $n nodes, 4 jobs ran, $(wc -l <"$RESULTS/agent-telemetry.jsonl" | tr -d ' ') records"
}
step_agent_match() {
  local rc=0 arc=0
  [ -s "$RESULTS/agent-jobs.json" ] && [ -s "$RESULTS/agent-telemetry.jsonl" ] || cant "no jobs or no records: run the agent step first"
  "$GPUWARDEN" anomaly --in "$RESULTS/agent-telemetry.jsonl" --idle-after 2m --format json >"$STEP_DIR/anomaly.json" || arc=$?
  "$GPUWARDEN" anomaly --in "$RESULTS/agent-telemetry.jsonl" --idle-after 2m >"$STEP_DIR/anomaly.txt" 2>&1 || true
  cat "$STEP_DIR/anomaly.txt"
  [ "$arc" = 0 ] || cant "gpuwarden anomaly exit $arc"
  python3 -I "$KIT_DIR/agent-compare.py" "$RESULTS/agent-jobs.json" "$RESULTS/agent-telemetry.jsonl" "$STEP_DIR/anomaly.json" >"$STEP_DIR/compare.txt" || rc=$?
  cat "$STEP_DIR/compare.txt"
  case "$rc" in
    0) pass "$(tail -n 1 "$STEP_DIR/compare.txt")" ;;
    1) fail "$(tail -n 1 "$STEP_DIR/compare.txt"): read compare.txt" ;;
    *) cant "the comparison could not run (exit $rc)" ;;
  esac
}
