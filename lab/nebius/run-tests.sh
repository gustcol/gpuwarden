#!/usr/bin/env bash
# shellcheck disable=SC2329  # step functions are called by name from run_step
# Run the GPUWarden lab procedure (docs/LAB.md steps 3 to 7, plus telemetry) against the Nebius lab cluster.
#
# usage: lab/nebius/run-tests.sh [--only T4,T5] [--skip T6] [--dry-run] [-h|--help]
#   --only LIST   run just these steps (comma separated, for example T4,T5)
#   --skip LIST   run everything except these
#   --dry-run     print the selected steps and the commands they would run, then exit 0. It does not
#                 contact the cluster, does not read the kubeconfig and does not build anything
#
# Steps:
#   T0 build and offline check       T4 verify b2 b3 b4 (shared memory, scratch, network)
#   T1 baseline scan (JSON + HTML)   T5 verify b1 and b5 on the GPU node
#   T2 tenants, scan, tenant rules   T6 telemetry agent, GPU workload, anomaly (needs AGENT_IMAGE)
#   T3 E4 positive control           T7 cleanup and check that nothing of ours is left in the cluster
#
# The cluster is reached only through lab/nebius/state/kubeconfig, with kubectl (--cli kubectl). Results go to
# lab/nebius/results/<UTC timestamp>/ with one log per step and a summary.md. A step that fails does not stop
# the others. Exit codes: 0 no step failed, 1 at least one FAIL or a setup error, 4 nothing failed but at
# least one step was inconclusive.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() { sed -n '3,20p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

ALL_STEPS="T0 T1 T2 T3 T4 T5 T6 T7"
ONLY=""
SKIP=""
PLAN_ONLY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) PLAN_ONLY=1 ;;
    --only) [ $# -ge 2 ] || die "--only needs a list"; ONLY="$2"; shift ;;
    --skip) [ $# -ge 2 ] || die "--skip needs a list"; SKIP="$2"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
  shift
done

csv_to_words() { printf '%s' "$1" | tr ',' ' ' | tr '[:lower:]' '[:upper:]'; }
ONLY="$(csv_to_words "$ONLY")"
SKIP="$(csv_to_words "$SKIP")"
for s in $ONLY $SKIP; do
  case " $ALL_STEPS " in *" $s "*) ;; *) die "unknown step: $s (valid: $ALL_STEPS)" ;; esac
done
selected() {
  case " $SKIP " in *" $1 "*) return 1 ;; esac
  [ -z "$ONLY" ] && return 0
  case " $ONLY " in *" $1 "*) return 0 ;; esac
  return 1
}

# --- dry run: print the plan and stop, before anything touches the cluster ---
plan() {
  case "$1" in
    T0) echo "make build; bin/gpuwarden scan --dir test/fixtures/good (want exit 0) and .../bad (want exit 1)" ;;
    T1) echo "kubectl get ns, get nodes; bin/gpuwarden scan --live --cli kubectl --json --html (read only)" ;;
    T2) echo "kubectl apply -f lab/e2-tenants.yaml; scan --live --namespace tenant-a and tenant-b (expect no tenant findings)" ;;
    T3) echo "kubectl apply -f lab/e4-broken.yaml (8 deliberately broken pods in gpuwarden-e4); scan --namespace gpuwarden-e4; check the expected rules fired" ;;
    T4) echo "kubectl apply -f lab/e2-tenants.yaml; gpuwarden verify b2 b3 b4 --cli kubectl --kubeconfig <lab kubeconfig> --yes (creates and deletes probe pods)" ;;
    T5) echo "gpuwarden verify b1 and, independently, b5 on the GPU node (probe pods with --image-cuda; needs an allocatable nvidia.com/gpu)" ;;
    T6) echo "apply a copy of deploy/agent/ with AGENT_IMAGE (the step is skipped when it is not set); GPU load pod gpw-gpu-load in tenant-a; collect agent logs; gpuwarden anomaly" ;;
    T7) echo "delete gpuwarden-e4, gpw-gpu-load, and only what T6 created (gpuwarden-agent objects; gpuwarden-system only if T6 created it); list what is left" ;;
  esac
}
if [ "$PLAN_ONLY" = 1 ]; then
  echo "Dry run: nothing is contacted, built or written. Steps that would run, in order:"
  for s in $ALL_STEPS; do
    if selected "$s"; then printf '  %s  %s\n' "$s" "$(plan "$s")"; fi
  done
  echo "Every cluster call goes through lab/nebius/state/kubeconfig (kubectl only); results would go to lab/nebius/results/<UTC timestamp>/."
  exit 0
fi

# --- setup ---
need jq
need make
need kubectl
# NEB_GPUWARDEN: use this binary (T0 still builds into bin/ and would not test it).
SEN="${NEB_GPUWARDEN:-$REPO_ROOT/bin/gpuwarden}"
NEEDS_CLUSTER=0
for s in $ALL_STEPS; do
  if [ "$s" != T0 ] && selected "$s"; then NEEDS_CLUSTER=1; fi
done
if [ "$NEEDS_CLUSTER" = 1 ]; then
  guard_kubeconfig
  # get-credentials writes exactly one context. More than one means somebody edited this file.
  nctx="$(kc config get-contexts -o name | wc -l | tr -d ' ')"
  [ "$nctx" = 1 ] || die "the lab kubeconfig has $nctx contexts, expected 1. Not touching anything."
fi

RES="$RESULTS_ROOT/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$RES"
chmod 700 "$RESULTS_ROOT" "$RES"
STEPS_TSV="$RES/steps.tsv"
: >"$STEPS_TSV"
log "results: $RES"

# Step return codes (a step function must return one of these)
V_PASS=0; V_FAIL=1; V_REVIEW=3; V_INCONC=4; V_SKIP=5
STEP_NOTE=""
note() { printf '%s\n' "$*" >>"$STEP_NOTE"; }
sen() { "$SEN" "$@"; }
kcl() { kc --request-timeout=60s "$@"; }

# T7 deletes only what carries the mark of this script. The steps run one by
# one, also days apart, so the proof is kept in the cluster.
NS_MARK=gpuwarden-lab/created-by
AGENT_MARK=gpuwarden-lab/agent
# mark_of NS KEY: the value of that annotation. Fails when the lookup fails.
mark_of() { kcl get namespace "$1" --ignore-not-found -o "jsonpath={.metadata.annotations.$2}"; }
# own_ns NS: create it with our mark unless it is there. One that is there is
# used and left as it is. The mark is part of the create, so a cut off run has it.
own_ns() {
  local found
  found="$(kcl get namespace "$1" --ignore-not-found -o name)" || return 1
  [ -z "$found" ] || return 0
  printf '{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"%s","annotations":{"%s":"run-tests"}}}\n' "$1" "$NS_MARK" |
    kcl create -f - >/dev/null
}

# --- summary ---
write_summary() {
  local f="$RES/summary.md" id title rc secs verdict nt
  {
    echo "# Nebius lab run $(basename "$RES")"
    echo
    echo "- started: $(basename "$RES") (UTC)"
    echo "- gpuwarden: $(cd "$REPO_ROOT" && git describe --tags --always --dirty 2>/dev/null || echo unknown)"
    [ -f "$RES/environment.txt" ] && echo "- environment: see environment.txt"
    echo "- platform namespaces passed to the scanner: ${PLATFORM_NAMESPACES:-none}"
    echo
    echo "| Step | What | Exit | Seconds | Verdict | Notes |"
    echo "| --- | --- | --- | --- | --- | --- |"
    while IFS=$'\t' read -r id title rc secs verdict nt; do
      [ -n "$id" ] || continue
      echo "| $id | $title | $rc | $secs | $verdict | $nt |"
    done <"$STEPS_TSV"
    echo
    echo "Verdicts: PASS, FAIL, REVIEW (ran, but a person has to look), INCONCLUSIVE (could not decide), SKIP."
    echo "Logs: one file per step next to this summary (T0.log and so on), plus the JSON and HTML reports."
  } >"$f"
}

verdict_name() {
  case "$1" in
    "$V_PASS") echo PASS ;;
    "$V_FAIL") echo FAIL ;;
    "$V_REVIEW") echo REVIEW ;;
    "$V_INCONC") echo INCONCLUSIVE ;;
    "$V_SKIP") echo SKIP ;;
    *) echo "ERROR($1)" ;;
  esac
}

N_FAIL=0
N_INCONC=0
run_step() {
  local id="$1" title="$2" fn="$3" rc=0 t0 dur verdict nt
  selected "$id" || return 0
  STEP_NOTE="$RES/$id.note"
  : >"$STEP_NOTE"
  log "== $id $title"
  t0=$SECONDS
  ( set +e; "$fn" ) >"$RES/$id.log" 2>&1 || rc=$?
  dur=$((SECONDS - t0))
  verdict="$(verdict_name "$rc")"
  nt="$(paste -sd'~' "$STEP_NOTE" | sed 's/~/ \/ /g; s/|/\//g')"
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$id" "$title" "$rc" "$dur" "$verdict" "$nt" >>"$STEPS_TSV"
  log "   $verdict in ${dur}s${nt:+: $nt}"
  case "$rc" in
    "$V_FAIL") N_FAIL=$((N_FAIL + 1)) ;;
    "$V_INCONC") N_INCONC=$((N_INCONC + 1)) ;;
    "$V_PASS"|"$V_REVIEW"|"$V_SKIP") ;;
    *) N_FAIL=$((N_FAIL + 1)) ;;
  esac
  write_summary
}

# --- shared helpers for the steps ---
# json_ok FILE: file exists, is JSON and has schemaVersion "1"
json_ok() { [ -s "$1" ] && jq -e '.schemaVersion == "1"' "$1" >/dev/null 2>&1; }

ensure_tenants() {
  kcl apply -f "$REPO_ROOT/lab/e2-tenants.yaml"
}

collect_env() {
  {
    echo "date_utc: $(date -u +%FT%TZ)"
    echo "gpuwarden: $(cd "$REPO_ROOT" && git describe --tags --always --dirty 2>/dev/null || echo unknown)"
    echo "kubectl server version:"
    kcl version -o json 2>&1 | jq -r '.serverVersion | "  \(.gitVersion) \(.platform)"' 2>/dev/null || echo "  unknown"
    echo "nodes:"
    kcl get nodes -o json 2>&1 | jq -r '.items[] | "  \(.metadata.name) kubelet=\(.status.nodeInfo.kubeletVersion) os=\(.status.nodeInfo.osImage) kernel=\(.status.nodeInfo.kernelVersion) runtime=\(.status.nodeInfo.containerRuntimeVersion) gpus=\(.status.allocatable["nvidia.com/gpu"] // "0") gpu_product=\(.metadata.labels["nvidia.com/gpu.product"] // "n/a") driver=\(.metadata.labels["nvidia.com/cuda.driver-version.full"] // .metadata.labels["nvidia.com/cuda.driver.major"] // "n/a")"' 2>/dev/null || echo "  unknown"
    echo "gpu operator or device plugin pods:"
    kcl get pods -A --no-headers 2>/dev/null | grep -i -E 'nvidia|gpu|dcgm' | sed 's/^/  /' || echo "  none found"
  } >"$RES/environment.txt" 2>&1
}

gpu_allocatable() {
  kcl get nodes -o json 2>/dev/null | jq -r '[.items[].status.allocatable["nvidia.com/gpu"] // "0" | tonumber] | add // 0'
}

# verify_result FILE ID: a short description of one probe from a verify JSON file
probe_line() {
  jq -r --arg id "$2" '.probes[] | select(.id == $id) | "\(.id) \(.verdict): broken=\(.broken.outcome // "n/a") isolated=\(.isolated.outcome // "n/a")"' "$1" 2>/dev/null
}

# --- T0 ---
t_T0() {
  local rc=0 good bad
  (cd "$REPO_ROOT" && make build) || { note "make build failed"; return "$V_FAIL"; }
  [ -x "$SEN" ] || { note "bin/gpuwarden is missing after make build"; return "$V_FAIL"; }
  sen scan --dir "$REPO_ROOT/test/fixtures/good" >/dev/null 2>&1 || rc=$?; good=$rc
  rc=0
  sen scan --dir "$REPO_ROOT/test/fixtures/bad" >/dev/null 2>&1 || rc=$?; bad=$rc
  note "built; offline scan good=$good (want 0), bad=$bad (want 1)"
  [ "$good" = 0 ] && [ "$bad" = 1 ] || return "$V_FAIL"
  return "$V_PASS"
}

# --- T1 ---
t_T1() {
  local rc=0 t0=$SECONDS json="$RES/T1-baseline.json" html="$RES/T1-baseline.html" dur cand
  local args=(scan --live --cli kubectl --json "$json" --html "$html")
  if [ -n "$PLATFORM_NAMESPACES" ]; then args+=(--platform-namespaces "$PLATFORM_NAMESPACES"); fi
  kcl get ns -o name >"$RES/T1-namespaces.txt" 2>&1 || true
  kcl get nodes -o wide >"$RES/T1-nodes.txt" 2>&1 || true
  sen "${args[@]}" || rc=$?
  dur=$((SECONDS - t0))
  note "scan exit $rc in ${dur}s (target: under 120s)"
  if [ "$rc" = 2 ] || ! json_ok "$json"; then
    note "the scan did not produce a valid report"
    return "$V_FAIL"
  fi
  note "platform=$(jq -r .platform "$json") findings=$(jq -r .summary.findings "$json") bySeverity=$(jq -c .summary.bySeverity "$json") skippedRules=$(jq -r '.skippedRules | length' "$json")"
  cand="$(jq -r '[.findings[] | select(.ruleId == "GPW-034") | .namespace] | unique | join(",")' "$json")"
  [ -z "$cand" ] || note "GPW-034 names these namespaces (managed add-ons? if so, put them in PLATFORM_NAMESPACES): $cand"
  note "after this first run, write down which namespaces are Nebius-managed (see T1-namespaces.txt)"
  [ "$rc" = 0 ] && return "$V_PASS"
  return "$V_REVIEW"
}

# --- T2 ---
t_T2() {
  local ns rc worst=0 bad=0 json n
  ensure_tenants || { note "could not apply lab/e2-tenants.yaml"; return "$V_FAIL"; }
  for ns in tenant-a tenant-b; do
    json="$RES/T2-scan-$ns.json"
    rc=0
    sen scan --live --cli kubectl --namespace "$ns" --json "$json" ${PLATFORM_NAMESPACES:+--platform-namespaces "$PLATFORM_NAMESPACES"} || rc=$?
    if [ "$rc" = 2 ] || ! json_ok "$json"; then note "$ns: scan failed (exit $rc)"; return "$V_FAIL"; fi
    [ "$rc" -le "$worst" ] || worst=$rc
    n="$(jq -r --arg ns "$ns" '[.findings[] | select(.namespace == $ns)] | length' "$json")"
    note "$ns: exit $rc, $n finding(s) in the namespace, $(jq -r .summary.findings "$json") in total (the rest are cluster wide)"
    if [ "$n" != 0 ]; then
      bad=1
      jq -r --arg ns "$ns" '.findings[] | select(.namespace == $ns) | "  \(.ruleId) \(.resource.kind)/\(.resource.name)"' "$json" || true
    fi
  done
  [ "$bad" = 0 ] || return "$V_FAIL"
  [ "$worst" = 0 ] && return "$V_PASS"
  note "no tenant findings, but the scan exit was $worst (cluster wide findings or skipped rules)"
  return "$V_REVIEW"
}

# --- T3 ---
t_T3() {
  local json="$RES/T3-scan-e4.json" rc=0 running=0 t0=$SECONDS platform rule missing="" expected="" i
  own_ns gpuwarden-e4 || { note "cannot tell whether namespace gpuwarden-e4 exists, so nothing was applied"; return "$V_INCONC"; }
  kcl apply -f "$REPO_ROOT/lab/e4-broken.yaml" || {
    note "apply failed. If e4-broken.yaml changed since the namespace was created: kubectl delete namespace gpuwarden-e4, then run T3 again"
    return "$V_FAIL"
  }
  while [ $((SECONDS - t0)) -lt 300 ]; do
    running="$(kcl get pods -n gpuwarden-e4 --no-headers 2>/dev/null | grep -c Running || true)"
    [ "$running" -ge 8 ] && break
    sleep 10
  done
  kcl get pods -n gpuwarden-e4 -o wide >"$RES/T3-pods.txt" 2>&1 || true
  kcl get events -n gpuwarden-e4 >"$RES/T3-events.txt" 2>&1 || true
  note "$running of 8 pods Running"
  sen scan --live --cli kubectl --namespace gpuwarden-e4 --json "$json" ${PLATFORM_NAMESPACES:+--platform-namespaces "$PLATFORM_NAMESPACES"} || rc=$?
  if [ "$rc" = 2 ] || ! json_ok "$json"; then note "scan failed (exit $rc)"; return "$V_FAIL"; fi
  platform="$(jq -r .platform "$json")"
  # docs/LAB.md step 5: Kubernetes GPW-001..014, 016..018, 020, 023; OpenShift adds 025, 027, 029
  for i in 001 002 003 004 005 006 007 008 009 010 011 012 013 014 016 017 018 020 023; do expected="$expected GPW-$i"; done
  if [ "$platform" = openshift ]; then expected="$expected GPW-025 GPW-027 GPW-029"; fi
  for rule in $expected; do
    jq -e --arg r "$rule" '[.findings[] | select(.ruleId == $r)] | length > 0' "$json" >/dev/null 2>&1 || missing="$missing $rule"
  done
  note "platform=$platform, scan exit $rc, findings=$(jq -r .summary.findings "$json")"
  note "extra rules seen (fine, see LAB.md): $(jq -r --arg exp " $expected " '[.findings[].ruleId] | unique | map(select(($exp | contains(" " + . + " ")) | not)) | join(" ")' "$json")"
  if [ -n "$missing" ]; then
    note "MISSING expected rules:$missing"
    [ "$running" -ge 8 ] || { note "fewer than 8 pods ran, so this is not a scanner verdict"; return "$V_INCONC"; }
    return "$V_FAIL"
  fi
  [ "$running" -ge 8 ] || { note "all expected rules present although only $running pods ran"; return "$V_REVIEW"; }
  return "$V_PASS"
}

# verify_step OUTFILE ARGS...: run gpuwarden verify and map its exit code (0 pass, 1 leak, 4 inconclusive, 2 error)
verify_rc=0
run_verify() {
  local out="$1"; shift
  verify_rc=0
  # The lab kubeconfig holds exactly one context (checked at start), so --yes
  # names no other cluster. --kubeconfig makes that explicit on every call.
  sen verify "$@" --cli kubectl --kubeconfig "$KUBECONFIG" --yes --timeout "$VERIFY_TIMEOUT" --json "$out" || verify_rc=$?
}

# --- T4 ---
t_T4() {
  local json="$RES/T4-verify.json" id
  ensure_tenants || { note "could not apply lab/e2-tenants.yaml"; return "$V_FAIL"; }
  own_ns gpuwarden-e4 || { note "cannot tell whether namespace gpuwarden-e4 exists"; return "$V_INCONC"; }
  run_verify "$json" b2 b3 b4
  if json_ok "$json"; then
    for id in B2 B3 B4; do note "$(probe_line "$json" "$id")"; done
  else
    note "no valid verify report (exit $verify_rc)"
  fi
  case "$verify_rc" in
    0) return "$V_PASS" ;;
    4) note "a positive control did not leak, or a run failed"; return "$V_INCONC" ;;
    1) note "LEAK in isolated mode: this is a finding, keep the logs"; return "$V_FAIL" ;;
    *) note "usage or cluster error (exit $verify_rc)"; return "$V_FAIL" ;;
  esac
}

# --- T5 ---
# worst_verdict A B: the more serious of two step verdicts (FAIL, then INCONCLUSIVE, then REVIEW, then PASS)
worst_verdict() {
  local v
  for v in "$V_FAIL" "$V_INCONC" "$V_REVIEW"; do
    if [ "$1" = "$v" ] || [ "$2" = "$v" ]; then echo "$v"; return 0; fi
  done
  echo "$V_PASS"
}

# B1 and B5 are independent probes (GPU memory, and GPU access without a request). Each runs whatever the
# other said, and the step verdict is the worse of the two.
t_T5() {
  local gpus b1=0 b5=0
  gpus="$(gpu_allocatable)"
  if [ "${gpus:-0}" -lt 1 ]; then
    note "no allocatable nvidia.com/gpu: install the GPU Operator or device plugin first (docs/NEBIUS.md)"
    return "$V_INCONC"
  fi
  ensure_tenants || { note "could not apply lab/e2-tenants.yaml"; return "$V_FAIL"; }
  own_ns gpuwarden-e4 || { note "cannot tell whether namespace gpuwarden-e4 exists"; return "$V_INCONC"; }
  t_T5_b1 || b1=$?
  t_T5_b5 || b5=$?
  return "$(worst_verdict "$b1" "$b5")"
}

t_T5_b1() {
  local json="$RES/T5-verify-b1.json" detail
  run_verify "$json" b1 --image-cuda "$IMAGE_CUDA"
  if ! json_ok "$json"; then note "B1: no valid verify report (exit $verify_rc)"; return "$V_FAIL"; fi
  note "$(probe_line "$json" B1) (image $IMAGE_CUDA)"
  detail="$(jq -r '.probes[] | select(.id == "B1") | .isolated.detail // ""' "$json")"
  [ -z "$detail" ] || note "isolated: $detail"
  case "$verify_rc" in
    0) ;;
    4) note "B1 inconclusive: see T5.log. Typical causes: image pull, driver or AppArmor, control did not leak"; return "$V_INCONC" ;;
    1) note "B1 LEAK in isolated mode: a finding, keep the logs"; return "$V_FAIL" ;;
    *) note "B1: usage or cluster error (exit $verify_rc)"; return "$V_FAIL" ;;
  esac
  # expected: control FOUND, isolated NOT_FOUND, and no leftover non-zero bytes ("N bytes were not 0")
  jq -e '.probes[] | select(.id == "B1") | .broken.outcome == "FOUND" and .isolated.outcome == "NOT_FOUND"' "$json" >/dev/null || return "$V_FAIL"
  case "$detail" in
    *"were not 0"*) note "isolated run saw leftover non-zero bytes (not the marker): REVIEW"; return "$V_REVIEW" ;;
  esac
  return "$V_PASS"
}

# B5: a tenant pod with no GPU request must not see a GPU. Runs after B1 on
# the same node, and runs even when B1 did not pass. A LEAK here on the provider's default setup is a provider
# finding: keep the logs and report it privately first (SECURITY.md).
t_T5_b5() {
  local json="$RES/T5-verify-b5.json"
  run_verify "$json" b5 --image-cuda "$IMAGE_CUDA"
  if ! json_ok "$json"; then note "B5: no valid verify report (exit $verify_rc)"; return "$V_FAIL"; fi
  note "$(probe_line "$json" B5)"
  case "$verify_rc" in
    0) return "$V_PASS" ;;
    4) note "B5 inconclusive: see T5.log"; return "$V_INCONC" ;;
    1) note "B5 LEAK: a pod with no GPU request saw a GPU. Provider finding, report privately first"; return "$V_FAIL" ;;
    *) note "B5: usage or cluster error (exit $verify_rc)"; return "$V_FAIL" ;;
  esac
}

# --- T6 ---
LOAD_POD=gpw-gpu-load
# The load pod is deleted by name, so it has to carry the lab's label.
load_pod_ours() {
  local found
  if ! found="$(kcl -n tenant-a get pod "$LOAD_POD" --ignore-not-found -o 'jsonpath={.metadata.name}:{.metadata.labels.app\.kubernetes\.io/managed-by}')"; then
    note "cannot tell whether pod tenant-a/$LOAD_POD exists, so it is left"; return 1
  fi
  [ -z "$found" ] || [ "$found" = "$LOAD_POD:gpuwarden-lab" ] ||
    { note "pod tenant-a/$LOAD_POD is not this lab's and is left. Delete it, if it is yours: kubectl -n tenant-a delete pod $LOAD_POD"; return 1; }
}
t_T6() {
  local mdir="$RES/T6-agent-manifests" f phase t0 tele="$RES/T6-telemetry.jsonl" arc=0 podrecs usagerecs nfind gpus
  if [ -z "$AGENT_IMAGE" ]; then
    note "AGENT_IMAGE is not set: build the image from the Dockerfile, push it somewhere the cluster can pull from, and set it"
    return "$V_SKIP"
  fi
  case "$AGENT_IMAGE" in *[!A-Za-z0-9./:@_-]*) note "AGENT_IMAGE has odd characters"; return "$V_FAIL" ;; esac
  gpus="$(gpu_allocatable)"
  if [ "${gpus:-0}" -lt 1 ]; then note "no allocatable nvidia.com/gpu"; return "$V_INCONC"; fi
  ensure_tenants || { note "could not apply lab/e2-tenants.yaml"; return "$V_FAIL"; }

  mkdir -p "$mdir"
  # An agent that somebody else installed is not changed: T7 would delete it.
  # A namespace gpuwarden-system that is there without an agent (the scanner
  # ServiceAccount of deploy/scanner-rbac.yaml lives there) is used and left.
  local mark found part
  made_ns=0
  if ! mark="$(mark_of gpuwarden-system "$AGENT_MARK")"; then
    note "cannot tell whether namespace gpuwarden-system exists, so nothing was applied"; return "$V_INCONC"
  fi
  if [ "$mark" != run-tests ]; then
    found=""
    if ! part="$(kcl get clusterrole,clusterrolebinding gpuwarden-agent --ignore-not-found -o name)"; then
      note "cannot tell whether an agent is installed, so nothing was applied"; return "$V_INCONC"
    fi
    found="$part"
    if ! part="$(kcl -n gpuwarden-system get daemonset,serviceaccount gpuwarden-agent --ignore-not-found -o name)"; then
      note "cannot tell whether an agent is installed, so nothing was applied"; return "$V_INCONC"
    fi
    found="$found$part"
    if [ -n "$found" ]; then
      note "an agent is installed already and this script did not install it, so nothing was applied. Look: kubectl -n gpuwarden-system get daemonset,serviceaccount; kubectl get clusterrole,clusterrolebinding gpuwarden-agent"
      return "$V_INCONC"
    fi
  fi
  own_ns gpuwarden-system || { note "could not create namespace gpuwarden-system"; return "$V_INCONC"; }
  mark="$(mark_of gpuwarden-system "$NS_MARK")" || { note "cannot tell who made gpuwarden-system"; return "$V_INCONC"; }
  [ "$mark" != run-tests ] || made_ns=1
  kcl annotate namespace gpuwarden-system "$AGENT_MARK=run-tests" --overwrite ||
    { note "could not mark gpuwarden-system, so the agent was not applied"; return "$V_INCONC"; }
  for f in "$REPO_ROOT"/deploy/agent/0*.yaml; do
    if [ "$made_ns" = 0 ] && [ "$(basename "$f")" = 00-namespace.yaml ]; then
      note "namespace gpuwarden-system already existed: left as it is, and T7 will not delete it"
      continue
    fi
    sed -E "s|image: ghcr.io/gustcol/gpuwarden:[^[:space:]]*|image: $AGENT_IMAGE|" "$f" |
      if [ "$DCGM" != 1 ]; then sed '/--dcgm-url=/d'
      elif [ -n "${DCGM_URL:-}" ]; then sed "s|--dcgm-url=.*|--dcgm-url=$DCGM_URL|"
      else cat; fi >"$mdir/$(basename "$f")"
  done
  grep -q "image: $AGENT_IMAGE" "$mdir/03-daemonset.yaml" || { note "could not set the agent image in the manifest (placeholder changed?)"; return "$V_FAIL"; }
  kcl apply -f "$mdir" || { note "applying the agent manifests failed"; return "$V_FAIL"; }
  if ! kcl -n gpuwarden-system rollout status ds/gpuwarden-agent --timeout=300s; then
    kcl -n gpuwarden-system describe pods >"$RES/T6-agent-describe.txt" 2>&1 || true
    note "agent DaemonSet did not become ready (T6-agent-describe.txt). Image pull?"
    return "$V_INCONC"
  fi

  cat >"$RES/T6-load-pod.yaml" <<'YAML'
apiVersion: v1
kind: Pod
metadata:
  name: gpw-gpu-load
  namespace: tenant-a
  labels:
    app.kubernetes.io/managed-by: gpuwarden-lab
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 1001
    runAsGroup: 1001
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: load
      image: __IMAGE__
      imagePullPolicy: IfNotPresent
      env:
        - {name: HOME, value: /work}
        - {name: TMPDIR, value: /work}
      command: ["/bin/sh", "-c"]
      args:
        - |
          set -e
          cd /work
          cat > load.cu <<'CU'
          #include <cstdio>
          #include <cstdlib>
          #include <ctime>
          #include <cuda_runtime.h>
          __global__ void spin(float *a, size_t n) {
            size_t i = blockIdx.x * (size_t)blockDim.x + threadIdx.x;
            if (i < n) { float x = a[i]; for (int k = 0; k < 20000; k++) x = x * 1.0000001f + 0.5f; a[i] = x; }
          }
          int main(int argc, char **argv) {
            int secs = argc > 1 ? atoi(argv[1]) : 60;
            size_t n = (size_t)1 << 26;
            float *d;
            if (cudaMalloc(&d, n * sizeof(float)) != cudaSuccess) { puts("cudaMalloc failed"); return 1; }
            cudaMemset(d, 0, n * sizeof(float));
            time_t t0 = time(0);
            while (time(0) - t0 < secs) { spin<<<(n + 255) / 256, 256>>>(d, n); cudaDeviceSynchronize(); }
            cudaFree(d);
            puts("done");
            return 0;
          }
          CU
          nvcc -O2 -o load load.cu
          exec ./load __SECS__
      resources:
        requests: {cpu: "2", memory: 4Gi, nvidia.com/gpu: "1"}
        limits: {cpu: "4", memory: 8Gi, nvidia.com/gpu: "1"}
      securityContext:
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
      volumeMounts:
        - {name: work, mountPath: /work}
  volumes:
    - name: work
      emptyDir: {}
YAML
  sed -i.bak "s|__IMAGE__|$IMAGE_CUDA|; s|__SECS__|$LOAD_SECONDS|" "$RES/T6-load-pod.yaml" && rm -f "$RES/T6-load-pod.yaml.bak"
  load_pod_ours || return "$V_INCONC"
  kcl -n tenant-a delete pod "$LOAD_POD" --ignore-not-found --wait=true --timeout=120s || true
  kcl apply -f "$RES/T6-load-pod.yaml" || { note "could not create the GPU workload"; return "$V_FAIL"; }
  note "GPU workload $LOAD_POD in tenant-a for about ${LOAD_SECONDS}s (plus image pull and compile)"

  t0=$SECONDS
  phase=""
  while [ $((SECONDS - t0)) -lt $((LOAD_SECONDS + 900)) ]; do
    phase="$(kcl -n tenant-a get pod "$LOAD_POD" -o jsonpath='{.status.phase}' 2>/dev/null || true)"
    case "$phase" in Succeeded|Failed) break ;; esac
    sleep 15
  done
  kcl -n tenant-a logs "$LOAD_POD" >"$RES/T6-load-pod.log" 2>&1 || true
  kcl -n tenant-a describe pod "$LOAD_POD" >"$RES/T6-load-pod-describe.txt" 2>&1 || true
  sleep 30
  kcl -n gpuwarden-system logs ds/gpuwarden-agent --since=2h 2>/dev/null | grep '^{' >"$tele" || true
  kcl -n tenant-a delete pod "$LOAD_POD" --ignore-not-found --wait=true --timeout=120s || true
  if [ "$phase" != Succeeded ]; then
    note "workload ended as '${phase:-unknown}' (T6-load-pod.log)"
    return "$V_INCONC"
  fi
  if [ ! -s "$tele" ]; then note "the agent wrote no JSON lines (T6.log, agent logs)"; return "$V_INCONC"; fi

  sen anomaly --in "$tele" --format text >"$RES/T6-anomaly.txt" 2>&1 || arc=$?
  sen anomaly --in "$tele" --format json >"$RES/T6-anomaly.json" 2>&1 || true
  podrecs="$(jq -s --arg p "$LOAD_POD" '[.[] | select(.type == "pod" and .pod == $p and (.gpuRequest // 0) >= 1)] | length' "$tele" 2>/dev/null || echo 0)"
  usagerecs="$(jq -s '[.[] | select(.type == "gpu_usage" and .namespace == "tenant-a")] | length' "$tele" 2>/dev/null || echo 0)"
  nfind="$(jq -r 'if type == "array" then length else (.findings // [] | length) end' "$RES/T6-anomaly.json" 2>/dev/null || echo "?")"
  note "records: $(wc -l <"$tele" | tr -d ' ') lines, $podrecs pod record(s) of the workload with a GPU request, $usagerecs gpu_usage record(s) for tenant-a (DCGM=$DCGM)"
  note "gpuwarden anomaly exit $arc, $nfind finding(s) (T6-anomaly.txt)"
  [ "$arc" = 0 ] || return "$V_FAIL"
  [ "$podrecs" -ge 1 ] || { note "the agent never saw the workload pod with its GPU request"; return "$V_FAIL"; }
  if [ "$DCGM" = 1 ] && [ "$usagerecs" -lt 1 ]; then note "DCGM=1 but no GPU usage was attributed to tenant-a (exporter reachable on node IP:9400?)"; return "$V_INCONC"; fi
  [ "$nfind" = 0 ] || return "$V_REVIEW"
  return "$V_PASS"
}

# --- T7 ---
t_T7() {
  local bad=0 out created_ns=0 agent_ours=0 made_e4=0 mark
  if ! mark="$(mark_of gpuwarden-e4 "$NS_MARK")"; then
    note "cannot tell who made namespace gpuwarden-e4: left in place"; bad=1
  elif [ "$mark" = run-tests ]; then
    made_e4=1
    kcl delete namespace gpuwarden-e4 --ignore-not-found --wait=true --timeout=300s || bad=1
  elif out="$(kcl get namespace gpuwarden-e4 --ignore-not-found -o name)" && [ -n "$out" ]; then
    note "namespace gpuwarden-e4 was not made by this script and is left. Delete it, if it is yours: kubectl delete namespace gpuwarden-e4"
  fi
  if load_pod_ours; then
    kcl -n tenant-a delete pod "$LOAD_POD" --ignore-not-found --wait=true --timeout=120s || bad=1
  else
    bad=1
  fi
  # Only what T6 installed, by the exact names in deploy/agent/: the DaemonSet, its ServiceAccount and the
  # gpuwarden-agent ClusterRole and binding. Not the whole directory (its namespace file would take
  # gpuwarden-system, and with it a scanner ServiceAccount from deploy/scanner-rbac.yaml, if one is there).
  if ! mark="$(mark_of gpuwarden-system "$AGENT_MARK")"; then
    note "cannot tell who installed the agent: left in place"; bad=1
  elif [ "$mark" = run-tests ]; then
    agent_ours=1
  else
    note "this script installed no agent, so none is deleted. If one of yours is left over: kubectl delete -f deploy/agent/01-serviceaccount.yaml -f deploy/agent/02-rbac.yaml -f deploy/agent/03-daemonset.yaml"
  fi
  if [ "$agent_ours" = 1 ]; then
    if kcl delete -f "$REPO_ROOT/deploy/agent/01-serviceaccount.yaml" -f "$REPO_ROOT/deploy/agent/02-rbac.yaml" \
      -f "$REPO_ROOT/deploy/agent/03-daemonset.yaml" --ignore-not-found --wait=true --timeout=180s; then
      # A later install is somebody else's.
      kcl annotate namespace gpuwarden-system "$AGENT_MARK-" || bad=1
    else
      bad=1
    fi
  fi
  # The namespace goes only if this script made it and no scanner ServiceAccount is in it.
  if ! mark="$(mark_of gpuwarden-system "$NS_MARK")"; then
    note "cannot tell who made namespace gpuwarden-system: left in place"; bad=1
  elif [ "$mark" = run-tests ]; then
    created_ns=1
  fi
  if [ "$created_ns" = 1 ]; then
    if ! out="$(kcl -n gpuwarden-system get serviceaccount gpuwarden-scanner --ignore-not-found -o name)"; then
      note "cannot tell whether gpuwarden-system holds the gpuwarden-scanner ServiceAccount: left in place"
      created_ns=0; bad=1
    elif [ -n "$out" ]; then
      note "gpuwarden-system holds the gpuwarden-scanner ServiceAccount: left in place"
      created_ns=0
    else
      kcl delete namespace gpuwarden-system --ignore-not-found --wait=true --timeout=180s || bad=1
    fi
  fi
  # verify: a failed lookup counts as "not verified", which is a failure here
  if out="$(kcl get pods -A -l app.kubernetes.io/managed-by=gpuwarden-verify -o name 2>&1)"; then
    if [ -n "$out" ]; then note "verify pods still exist: $(printf '%s' "$out" | tr '\n' ' ')"; bad=1; else note "no gpuwarden-verify pods left"; fi
  else
    note "NOT VERIFIED: could not list pods ($out)"; bad=1
  fi
  if out="$(kcl get ns -o name 2>&1)"; then
    if [ "$made_e4" = 1 ] && printf '%s\n' "$out" | grep -E -x 'namespace/gpuwarden-e4' >/dev/null; then note "namespace gpuwarden-e4 still exists"; bad=1; fi
    if [ "$created_ns" = 1 ] && printf '%s\n' "$out" | grep -E -x 'namespace/gpuwarden-system' >/dev/null; then note "namespace gpuwarden-system (created by T6) still exists"; bad=1; fi
  else
    note "NOT VERIFIED: could not list namespaces"; bad=1
  fi
  if out="$(kcl get clusterrole,clusterrolebinding -o name 2>&1)"; then
    if [ "$agent_ours" = 1 ] && printf '%s\n' "$out" | grep -E -x '.*/gpuwarden-agent' >/dev/null; then note "agent ClusterRole or binding still exists"; bad=1; fi
  else
    note "NOT VERIFIED: could not list cluster roles"; bad=1
  fi
  [ "$bad" = 0 ] || return "$V_FAIL"
  note "tenant-a and tenant-b stay; the cluster goes away with down.sh"
  return "$V_PASS"
}

# --- run ---
if [ "$NEEDS_CLUSTER" = 1 ]; then
  collect_env || true
fi
run_step T0 "build and offline check" t_T0
run_step T1 "baseline scan" t_T1
run_step T2 "tenants and tenant rules" t_T2
run_step T3 "E4 positive control" t_T3
run_step T4 "verify b2 b3 b4" t_T4
run_step T5 "verify b1 on the GPU node" t_T5
run_step T6 "telemetry agent and anomaly" t_T6
run_step T7 "cleanup" t_T7
write_summary

echo
cat "$RES/summary.md"
echo
echo "results: $RES"
[ "$N_FAIL" -eq 0 ] || exit 1
[ "$N_INCONC" -eq 0 ] || exit 4
exit 0
