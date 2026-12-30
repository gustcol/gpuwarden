# shellcheck shell=bash
# k3s, the GPU Operator and the Kubernetes tests of session 2.
# Source after lib.sh, common.sh and gpu.sh.

KUBE_DIR="$LAB_HOME/kube"
KUBE="$KUBE_DIR/kubeconfig"
GPU_NS=gpu-operator
DCGM_SVC_URL="http://nvidia-dcgm-exporter.$GPU_NS.svc:9400/metrics"
AGENT_TAG=docker.io/library/gpuwarden-lab-agent:dev

# Only ever the kubeconfig of the k3s this kit installed.
kc() {
  [ -f "$KUBE" ] || cant "no kubeconfig at $KUBE: run the k3s step first"
  kubectl --kubeconfig "$KUBE" --request-timeout=60s "$@"
}
# --- namespaces a script made itself ---
# A script deletes only the namespaces that carry its own mark. The mark is set
# by the create itself, so a run that was cut off can still clean up later.
NS_MARK=gpuwarden-lab/created-by
# ns_mark NS: nothing when there is no such namespace, "-" when it has no mark,
# else who made it. Fails when the lookup fails: that is not an absent one.
ns_mark() {
  local out
  out="$(kc get namespace "$1" --ignore-not-found -o "jsonpath={.metadata.name}:{.metadata.annotations.$NS_MARK}")" || return 1
  case "$out" in
    "") ;;
    *:) echo - ;;
    *) echo "${out#*:}" ;;
  esac
}
ns_create() { # NS OWNER
  printf '{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"%s","annotations":{"%s":"%s"}}}\n' "$1" "$NS_MARK" "$2" |
    kc create -f - >/dev/null
}

gpu_allocatable() {
  kc get nodes -o json | python3 -I -c 'import json,sys
print(sum(int(n["status"].get("allocatable", {}).get("nvidia.com/gpu", "0")) for n in json.load(sys.stdin)["items"]))'
}
node_name() { kc get nodes -o 'jsonpath={.items[0].metadata.name}'; }
node_label() { kc get node "$(node_name)" -o json | python3 -I -c 'import json,sys
print(json.load(sys.stdin)["metadata"]["labels"].get(sys.argv[1], ""))' "$1"; }

gw_scan() { # OUT [ARGS...]: live scan; exit 1 and 3 are normal (findings, skipped rules)
  local out="$1" rc=0
  shift
  "$GPUWARDEN" scan --live --cli kubectl --kubeconfig "$KUBE" --platform-namespaces "$GPU_NS" --json "$out" "$@" >"$out.txt" 2>&1 || rc=$?
  [ -s "$out" ] || { cat "$out.txt"; fail "the scan wrote no report (exit $rc)"; }
}
has_rule() { # FILE RULE
  python3 -I -c 'import json,sys
sys.exit(0 if any(f["ruleId"] == sys.argv[2] for f in json.load(open(sys.argv[1]))["findings"]) else 1)' "$1" "$2"
}

# The verify of this build may or may not have a probe; ask it.
# (-h exits 2, which pipefail would take for "not there".)
has_probe() { { "$GPUWARDEN" verify -h 2>&1 || true; } | grep -iw "$1" >/dev/null; }

VRC=0
gw_verify() { # OUT PROBE... ; VRC: 0 pass, 1 leak, 4 inconclusive
  local out="$1"
  shift
  VRC=0
  "$GPUWARDEN" verify "$@" --cli kubectl --kubeconfig "$KUBE" --yes --json "$out" >"$out.txt" 2>&1 || VRC=$?
  cat "$out.txt"
}

step_toolkit() {
  local name debs=()
  # Some images ship it. Installing another version over it would fail or downgrade.
  if have nvidia-ctk; then pass "kept the toolkit that was there: $(nvidia-ctk --version 2>&1 | head -n 1)"; fi
  while read -r name _; do debs+=("$DL/${name}_${NCT_VERSION}_amd64.deb"); done <<<"$NCT_DEBS"
  export DEBIAN_FRONTEND=noninteractive
  run apt-get install -y -q -o DPkg::Lock::Timeout=300 "${debs[@]}"
  run nvidia-ctk --version
  pass "nvidia-container-toolkit $NCT_VERSION"
}

step_k3s() {
  mkdir -p /var/lib/rancher/k3s/agent/images "$KUBE_DIR"
  run install -m 0755 "$DL/k3s" /usr/local/bin/k3s
  cp "$DL/k3s-airgap-images-amd64.tar" /var/lib/rancher/k3s/agent/images/
  : >"$LAB_HOME/k3s-installed"
  # Without the GPU Operator's CDI devices, GPU pods need nvidia as the default runtime.
  local extra=""
  [ "${GPU_CDI:-1}" = 1 ] || extra="--default-runtime=nvidia"
  INSTALL_K3S_SKIP_DOWNLOAD=true INSTALL_K3S_EXEC="server --write-kubeconfig-mode=600 --disable=traefik $extra" \
    run sh "$DL/k3s-install.sh"
  until_ok 240 test -s /etc/rancher/k3s/k3s.yaml || fail "k3s wrote no kubeconfig"
  install -m 0600 /etc/rancher/k3s/k3s.yaml "$KUBE"
  until_ok 240 kc wait --for=condition=Ready node --all --timeout=10s || { journalctl -u k3s -n 80 --no-pager || true; fail "the node did not become Ready"; }
  until_ok 240 kc -n kube-system rollout status deploy/coredns --timeout=10s || fail "coredns did not start"
  if have nvidia-ctk; then grep -q 'runtimes.*nvidia' /var/lib/rancher/k3s/agent/etc/containerd/config.toml \
    || note "k3s did not register the nvidia runtime"; fi
  pass "k3s $K3S_VERSION is Ready"
}

step_images() {
  local pids=() img
  for img in "$IMAGE_CUDA_PINNED" "$IMAGE_BUSYBOX"; do
    run k3s crictl pull "$img" >"$STEP_DIR/pull-$(basename "${img%%[:@]*}").log" & pids+=($!)
  done
  wait_all "${pids[@]}" || fail "an image could not be pulled"
  pass "CUDA and busybox images are on the node"
}

helm_lab() { "$BIN/helm" --kubeconfig "$KUBE" "$@"; }

operator_install() { # CDI(true|false)
  run helm_lab upgrade --install gpu-operator "$DL/gpu-operator.tgz" -n "$GPU_NS" --create-namespace \
    --set driver.enabled=false --set toolkit.enabled=false --set "cdi.enabled=$1" \
    --set migManager.enabled=true --wait --timeout 8m
}
has_gpu() { kc get nodes -o json | grep '"nvidia.com/gpu": "[1-9]' >/dev/null; }
smoke_ended() { kc get pod gpw-smoke -o 'jsonpath={.status.phase}' | grep -Eq 'Succeeded|Failed'; }

# A pod that asks for a GPU the ordinary way must get one, or B1 and T6 mean nothing.
gpu_smoke() {
  until_ok 240 has_gpu || { note "no allocatable nvidia.com/gpu"; return 1; }
  kc delete pod gpw-smoke -n default --ignore-not-found --wait=true
  kc apply -f - <<YAML
apiVersion: v1
kind: Pod
metadata: {name: gpw-smoke, namespace: default}
spec:
  restartPolicy: Never
  containers:
    - name: smoke
      image: $IMAGE_CUDA_PINNED
      command: ["nvidia-smi", "-L"]
      resources: {limits: {nvidia.com/gpu: "1"}}
YAML
  until_ok 180 smoke_ended || true
  kc logs gpw-smoke >"$STEP_DIR/smoke.log" 2>&1 || true
  kc describe pod gpw-smoke >"$STEP_DIR/smoke-describe.txt" 2>&1 || true
  cat "$STEP_DIR/smoke.log"
  kc delete pod gpw-smoke --wait=true --timeout=60s || unconfirmed "pod default/gpw-smoke is not confirmed gone"
  grep -q '^GPU ' "$STEP_DIR/smoke.log"
}

step_gpu_operator() {
  local cdi=true
  [ "${GPU_CDI:-1}" = 1 ] || cdi=false
  tar -C "$BIN" --strip-components=1 -xzf "$DL/helm.tar.gz" linux-amd64/helm
  if ! { operator_install "$cdi" && gpu_smoke; }; then
    kc -n "$GPU_NS" get pods -o wide | tee "$STEP_DIR/pods-first-try.txt" || true
    [ "$cdi" = true ] || fail "a GPU pod gets no GPU with the nvidia default runtime either"
    # Second way, tried at once because the VM is billing: no CDI, nvidia as the default runtime.
    note "with CDI a GPU pod got no GPU; trying with nvidia as the default runtime. This changes what B5 means"
    mkdir -p /etc/rancher/k3s
    echo 'default-runtime: nvidia' >/etc/rancher/k3s/config.yaml
    run systemctl restart k3s
    until_ok 180 kc wait --for=condition=Ready node --all --timeout=10s || fail "k3s did not come back"
    cdi=false
    operator_install "$cdi" && gpu_smoke || { kc -n "$GPU_NS" get pods -o wide || true; fail "a GPU pod gets no GPU either way"; }
  fi
  until_ok 300 kc -n "$GPU_NS" rollout status ds/nvidia-dcgm-exporter --timeout=10s || note "dcgm-exporter is not ready"
  kc -n "$GPU_NS" get pods -o wide
  pass "GPU Operator $GPU_OPERATOR_VERSION, $(gpu_allocatable) allocatable GPU(s), cdi.enabled=$cdi"
}

step_t0() {
  local good=0 bad=0
  "$GPUWARDEN" scan --dir "$REPO_ROOT/test/fixtures/good" >"$STEP_DIR/good.txt" 2>&1 || good=$?
  "$GPUWARDEN" scan --dir "$REPO_ROOT/test/fixtures/bad" >"$STEP_DIR/bad.txt" 2>&1 || bad=$?
  note "offline scan: good=$good (want 0), bad=$bad (want 1)"
  [ "$good" = 0 ] && [ "$bad" = 1 ] || fail "the offline scans did not give 0 and 1"
  pass
}

# run_neb ID REVIEW_IS_PASS: one step of lab/nebius/run-tests.sh against this k3s.
run_neb() {
  local id="$1" review_ok="$2" tsv line verdict text
  [ -f "$KUBE" ] || cant "no kubeconfig: run the k3s step first"
  rc_of env NEB_STATE_DIR="$KUBE_DIR" NEB_RESULTS_ROOT="$STEP_DIR/run" NEB_GPUWARDEN="$GPUWARDEN" \
    PLATFORM_NAMESPACES="$GPU_NS" IMAGE_CUDA="$IMAGE_CUDA_PINNED" VERIFY_TIMEOUT=5m DCGM=1 DCGM_URL="$DCGM_SVC_URL" \
    AGENT_IMAGE="${AGENT_IMAGE:-}" bash "$REPO_ROOT/lab/nebius/run-tests.sh" --only "$id"
  tsv="$(ls "$STEP_DIR"/run/*/steps.tsv 2>/dev/null | head -n 1)"
  [ -n "$tsv" ] || cant "run-tests.sh did not get as far as a result (exit $RC)"
  line="$(grep "^$id	" "$tsv" || true)"
  [ -n "$line" ] || cant "no result for $id (exit $RC)"
  verdict="$(printf '%s' "$line" | cut -f5)"
  text="$(printf '%s' "$line" | cut -f6)"
  # An extra condition a step puts on a good result.
  if [ -n "${NEB_CHECK:-}" ] && [ "$verdict" = PASS ]; then "$NEB_CHECK"; fi
  case "$verdict" in
    PASS) pass "$text" ;;
    FAIL) fail "$text" ;;
    REVIEW)
      [ "$review_ok" = 1 ] && pass "$text (the report has findings or notes to read)"
      cant "needs a person to read it: $text" ;;
    *) cant "$verdict: $text" ;;
  esac
}
step_t1() { run_neb T1 1; }
step_t2() { run_neb T2 1; }
step_t3() { run_neb T3 0; }
step_t4() { run_neb T4 0; }
step_t7() { run_neb T7 0; }

# --- B1 and B5 ---
probe_step() { # PROBE TIMEOUT EXTRA...
  local probe="$1" tmo="$2" json="$STEP_DIR/verify.json"
  shift 2
  [ "$(gpu_allocatable)" -ge 1 ] || cant "no allocatable nvidia.com/gpu"
  kc apply -f "$REPO_ROOT/lab/e2-tenants.yaml"
  gw_verify "$json" "$probe" --image-cuda "$IMAGE_CUDA_PINNED" --timeout "$tmo" "$@"
  case "$VRC" in
    0)
      if grep -q 'were not 0' "$json"; then cant "isolated run saw leftover bytes that are not the marker: read verify.json"; fi
      pass "$probe: PASS" ;;
    1) fail "$probe LEAK. This is a finding about this setup: keep the logs (SECURITY.md before publishing)" ;;
    4) cant "$probe inconclusive, see output.log" ;;
    *) fail "$probe: usage or cluster error, exit $VRC" ;;
  esac
}
step_b1() { probe_step b1 5m; }
step_b1_full() { probe_step b1 10m --cap-mib 0; }
step_b5() { probe_step b5 5m; }

# The same probe with the NVIDIA runtime told to ignore NVIDIA_VISIBLE_DEVICES
# from unprivileged containers. Put back afterwards.
step_b5_hardened() {
  local cfg="${NCT_CONFIG:-/etc/nvidia-container-runtime/config.toml}"
  [ -f "$cfg" ] || cant "no $cfg"
  cp "$cfg" "$STEP_DIR/config.toml.before"
  # shellcheck disable=SC2064
  trap "cp '$STEP_DIR/config.toml.before' '$cfg'" EXIT
  run nvidia-ctk config --in-place --set accept-nvidia-visible-devices-envvar-when-unprivileged=false --config "$cfg"
  probe_step b5 5m
}

# --- time slicing, GPW-048 ---
ts_pod() { # NAMESPACE
  kc apply -f - <<YAML
apiVersion: v1
kind: Pod
metadata: {name: gpw-share, namespace: $1, labels: {app.kubernetes.io/managed-by: gpuwarden-lab}}
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, runAsUser: 1001, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: share
      image: $IMAGE_CUDA_PINNED
      command: ["sleep", "900"]
      securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: ["ALL"]}}
      resources:
        requests: {cpu: 100m, memory: 128Mi, nvidia.com/gpu: "1"}
        limits: {cpu: "1", memory: 1Gi, nvidia.com/gpu: "1"}
YAML
}
gpus_are() { [ "$(gpu_allocatable)" = "$1" ]; }
replicas_are() { [ "$(node_label nvidia.com/gpu.replicas)" = "$1" ] && [ "$(gpu_allocatable)" = "$1" ]; }
replicas_back() { local n; n="$(node_label nvidia.com/gpu.replicas)" && [ "$n" != 4 ]; }
ts_cleanup() {
  local ns
  for ns in tenant-a tenant-b; do
    kc -n "$ns" delete pod gpw-share --ignore-not-found --wait=true --timeout=90s ||
      unconfirmed "pod $ns/gpw-share is not confirmed gone"
  done
  kc patch clusterpolicies.nvidia.com/cluster-policy --type merge -p '{"spec":{"devicePlugin":{"config":{"name":"","default":""}}}}' ||
    unconfirmed "could not take the sharing config out of the ClusterPolicy: check spec.devicePlugin.config"
  # The next steps expect one GPU per card again.
  until_ok 180 replicas_back || unconfirmed "the node still advertises replicas"
}

step_time_slicing() {
  [ "$(gpu_allocatable)" -ge 1 ] || cant "no allocatable nvidia.com/gpu"
  local n
  n="$(gpu_allocatable)"
  kc apply -f "$REPO_ROOT/lab/e2-tenants.yaml"
  kc apply -f - <<'YAML'
apiVersion: v1
kind: ConfigMap
metadata: {name: gpw-time-slicing, namespace: gpu-operator}
data:
  any: |-
    version: v1
    flags: {migStrategy: none}
    sharing:
      timeSlicing:
        resources:
          - {name: nvidia.com/gpu, replicas: 4}
YAML
  trap 'step_cleanup ts_cleanup' EXIT
  kc patch clusterpolicies.nvidia.com/cluster-policy --type merge -p '{"spec":{"devicePlugin":{"config":{"name":"gpw-time-slicing","default":"any"}}}}'
  until_ok 300 replicas_are $((n * 4)) || cant "the node did not advertise 4 replicas per GPU in 5 minutes"
  note "nvidia.com/gpu.replicas=$(node_label nvidia.com/gpu.replicas), sharing strategy '$(node_label nvidia.com/gpu.sharing-strategy)'"
  ts_pod tenant-a
  until_ok 180 kc wait --for=condition=Ready -n tenant-a pod/gpw-share --timeout=10s || cant "the tenant-a pod did not start"
  gw_scan "$STEP_DIR/one-tenant.json"
  ts_pod tenant-b
  until_ok 180 kc wait --for=condition=Ready -n tenant-b pod/gpw-share --timeout=10s || cant "the tenant-b pod did not start"
  gw_scan "$STEP_DIR/two-tenants.json"
  ! has_rule "$STEP_DIR/one-tenant.json" GPW-048 || fail "GPW-048 fired with one tenant on the node"
  has_rule "$STEP_DIR/two-tenants.json" GPW-048 || fail "two tenants share a time-sliced GPU and GPW-048 did not fire"
  pass "GPW-048 is silent with one tenant and fires with two"
}

# --- GPU metrics exposure: GPW-067 and verify b6 ---
fetch_metrics() { # NAMESPACE NAME: 0 when a pod there reads GPU metrics
  kc get namespace "$1" >/dev/null 2>&1 || kc create namespace "$1" >/dev/null
  kc -n "$1" delete pod "$2" --ignore-not-found --wait=true >/dev/null
  # A few tries: a new pod's first request can be refused before the policies
  # that allow it are in place.
  kc -n "$1" run "$2" --image="$IMAGE_BUSYBOX" --restart=Never --command -- \
    sh -c "for i in 1 2 3 4 5; do wget -T 5 -qO- $DCGM_SVC_URL | grep -m 3 '^DCGM_FI_' && exit 0; sleep 1; done; exit 1" >/dev/null
  until_ok 90 sh -c "kubectl --kubeconfig '$KUBE' -n '$1' get pod '$2' -o jsonpath='{.status.phase}' | grep -Eq 'Succeeded|Failed'" || true
  local phase
  phase="$(kc -n "$1" get pod "$2" -o 'jsonpath={.status.phase}')"
  kc -n "$1" logs "$2" >"$STEP_DIR/$2.log" 2>&1 || true
  kc -n "$1" delete pod "$2" --wait=true --timeout=60s >/dev/null || unconfirmed "pod $1/$2 is not confirmed gone"
  case "$phase" in Succeeded) return 0 ;; Failed) return 1 ;; *) cant "the fetch pod did not finish (phase $phase)" ;; esac
}
metrics_cleanup() {
  kc -n "$GPU_NS" delete networkpolicy gpw-lab-exporter --ignore-not-found ||
    unconfirmed "could not delete NetworkPolicy gpw-lab-exporter in $GPU_NS"
  kc delete namespace gpw-lab-open --ignore-not-found --wait=true --timeout=150s ||
    unconfirmed "namespace gpw-lab-open is not confirmed gone"
}

step_gpu_metrics() {
  local open=no closed=no allowed=no again=no b6="not in this build" scan067=no
  trap 'step_cleanup metrics_cleanup' EXIT
  kc -n "$GPU_NS" get svc nvidia-dcgm-exporter >/dev/null || cant "there is no nvidia-dcgm-exporter service"
  kc apply -f "$REPO_ROOT/lab/e2-tenants.yaml"
  if fetch_metrics gpw-lab-open before; then open=yes; fi
  note "a pod in a namespace without NetworkPolicy reads DCGM metrics: $open"
  gw_scan "$STEP_DIR/scan.json"
  if "$GPUWARDEN" rules 2>/dev/null | grep 'GPW-067' >/dev/null; then
    if has_rule "$STEP_DIR/scan.json" GPW-067; then scan067=yes; fi
    note "GPW-067 in the scan: $scan067"
  else
    scan067="not in this build"
    note "this build has no GPW-067"
  fi
  if has_probe b6; then
    gw_verify "$STEP_DIR/b6.json" b6 --timeout 10m
    case "$VRC" in 0) b6=PASS ;; 1) b6=LEAK ;; *) b6=INCONCLUSIVE ;; esac
  fi
  note "verify b6: $b6"
  # The control the other way: with ingress closed the same fetch must fail.
  kc apply -f - <<YAML
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: gpw-lab-exporter, namespace: $GPU_NS}
spec:
  podSelector: {matchLabels: {app: nvidia-dcgm-exporter}}
  policyTypes: [Ingress]
  ingress: [{from: [{podSelector: {}}]}]
YAML
  sleep 10
  if fetch_metrics gpw-lab-open after; then closed=no; else closed=yes; fi
  note "with an ingress policy on the exporter the fetch is blocked: $closed"
  # A blocked fetch means little unless the exporter still serves: ask from a pod
  # the policy allows, then take the policy away and ask from the first one again.
  if fetch_metrics "$GPU_NS" gpw-lab-allowed; then allowed=yes; fi
  note "a pod the policy allows still reads them: $allowed"
  kc -n "$GPU_NS" delete networkpolicy gpw-lab-exporter
  sleep 10
  if fetch_metrics gpw-lab-open again; then again=yes; fi
  note "with the policy removed the open namespace reads them again: $again"
  [ "$open" = yes ] || cant "the exporter was not readable even without a policy, so nothing was tested"
  [ "$closed" = yes ] || fail "the ingress policy did not block the fetch"
  [ "$allowed" = yes ] && [ "$again" = yes ] \
    || cant "the exporter stopped answering during the test, so the blocked fetch may not be the policy's doing"
  [ "$scan067" != "not in this build" ] && [ "$b6" != "not in this build" ] \
    || cant "GPW-067 or verify b6 is not in this build (commit $(repo_commit)): run this step again with a newer one"
  [ "$b6" != INCONCLUSIVE ] || cant "verify b6 could not tell, see b6.json"
  if [ "$b6" = LEAK ] && [ "$scan067" = no ]; then fail "b6 read metrics from a tenant pod and GPW-067 did not fire"; fi
  pass "GPW-067: $scan067, b6: $b6, open namespace reads metrics, ingress policy blocks it"
}

# --- telemetry agent ---
# A one layer image from the static binary, imported into containerd: no
# registry and no docker needed.
agent_image() { # OUT.tar
  python3 -I - "$GPUWARDEN" "$1" "$AGENT_TAG" <<'PY'
import hashlib, io, json, sys, tarfile
binary, out, tag = sys.argv[1:4]
def add(tar, name, data, mode=0o644):
    info = tarfile.TarInfo(name)
    info.size, info.mode = len(data), mode
    tar.addfile(info, io.BytesIO(data))
layer = io.BytesIO()
with tarfile.open(fileobj=layer, mode="w") as t:
    add(t, "usr/local/bin/gpuwarden", open(binary, "rb").read(), 0o755)
layer = layer.getvalue()
config = json.dumps({"architecture": "amd64", "os": "linux",
    "config": {"User": "65532:65532", "Entrypoint": ["/usr/local/bin/gpuwarden"], "Cmd": ["agent"]},
    "rootfs": {"type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(layer).hexdigest()]}}).encode()
with tarfile.open(out, "w") as t:
    add(t, "config.json", config)
    add(t, "layer.tar", layer)
    add(t, "manifest.json", json.dumps([{"Config": "config.json", "RepoTags": [tag], "Layers": ["layer.tar"]}]).encode())
PY
}

# A run in which the GPU never did anything shows nothing about the detectors.
load_seen() {
  local f
  f="$(ls "$STEP_DIR"/run/*/T6-telemetry.jsonl 2>/dev/null | head -n 1)"
  python3 -I - "${f:-/dev/null}" <<'PY' || cant "no tenant-a usage record with a GPU load above 0%"
import json, sys
for line in open(sys.argv[1]):
    r = json.loads(line)
    if r.get("namespace") == "tenant-a" and (r.get("gpuUtilPercent") or 0) > 0:
        sys.exit(0)
sys.exit(1)
PY
}

step_telemetry() {
  [ "$(gpu_allocatable)" -ge 1 ] || cant "no allocatable nvidia.com/gpu"
  agent_image "$LAB_HOME/agent.tar"
  run k3s ctr -n k8s.io images import "$LAB_HOME/agent.tar"
  export AGENT_IMAGE="$AGENT_TAG"
  NEB_CHECK=load_seen
  run_neb T6 0
}

# --- MIG, last ---
mig_state_is() { [ "$(node_label nvidia.com/mig.config.state)" = "$1" ]; }
mig_set() { # LAYOUT
  kc label node "$(node_name)" "nvidia.com/mig.config=$1" --overwrite
  sleep 20
  until_ok 420 sh -c "kubectl --kubeconfig '$KUBE' get nodes -o json | grep -Eq '\"nvidia.com/mig.config.state\": \"(success|failed|rebooting)\"'" || return 1
  note "mig.config=$1: state $(node_label nvidia.com/mig.config.state)"
  mig_state_is success
}

gpus_any() { [ "$(gpu_allocatable)" -ge 1 ]; }
# Pods that hold a slice keep the layout from changing.
mig_cleanup() {
  local ns
  for ns in tenant-a tenant-b; do
    kc -n "$ns" delete pod gpw-share --ignore-not-found --wait=true --timeout=60s ||
      unconfirmed "pod $ns/gpw-share is not confirmed gone"
  done
  mig_set all-disabled || unconfirmed "MIG is still on: nvidia-smi -mig 0"
}
mig_b1() { # OUT [ARGS...]
  local out="$1"
  shift
  gw_verify "$out" b1 --image-cuda "$IMAGE_CUDA_PINNED" --cap-mib 2048 --timeout 5m "$@"
}
# b1_is OUT KIND: what a b1 report shows. control: the positive control leaked.
# nomatch: inconclusive only because the reader never got the writer's slice.
b1_is() {
  python3 -I -c 'import json,sys
p = json.load(open(sys.argv[1]))["probes"][0]
if sys.argv[2] == "control":
    ok = p["broken"]["outcome"] == "FOUND"
else:
    d = p["isolated"]["detail"]
    ok = d.startswith("INCONCLUSIVE: the writer used GPU MIG-") and "in all" in d
sys.exit(0 if ok else 1)' "$1" "$2"
}

step_mig() {
  [ -f "$LAB_HOME/mig-available" ] || cant "the mig-check step found that MIG cannot be turned on here"
  until_ok 240 gpus_any || cant "no allocatable nvidia.com/gpu"
  local small=all-1g.5gb whole=all-7g.40gb ns seven
  if [ "$(gpu_query memory.total)" -ge 60000 ]; then small=all-1g.10gb whole=all-7g.80gb; fi
  systemctl stop nvidia-dcgm 2>/dev/null || true
  trap 'step_cleanup mig_cleanup' EXIT
  mig_set "$small" || cant "MIG layout $small was not applied (state $(node_label nvidia.com/mig.config.state)). The kit does not reboot"
  "$NVIDIA_SMI" -L
  until_ok 240 gpus_are 7 || cant "the node does not advertise seven slices"
  note "allocatable nvidia.com/gpu: $(gpu_allocatable), replicas label '$(node_label nvidia.com/gpu.replicas)'"
  kc apply -f "$REPO_ROOT/lab/e2-tenants.yaml" || cant "could not create the tenants"
  # The sharing rules judge running pods: give each tenant a slice first.
  for ns in tenant-a tenant-b; do
    ts_pod "$ns" || cant "could not create the $ns pod"
    until_ok 240 kc wait --for=condition=Ready -n "$ns" pod/gpw-share --timeout=10s || cant "the $ns pod did not get a slice"
  done
  gw_scan "$STEP_DIR/scan.json"
  for ns in tenant-a tenant-b; do
    kc -n "$ns" delete pod gpw-share --wait=true --timeout=90s || cant "could not delete the $ns pod"
  done
  note "GPU sharing rules in the scan: $(python3 -I -c 'import json,sys
print(" ".join(sorted({f["ruleId"] for f in json.load(open(sys.argv[1]))["findings"] if "GPW-035" <= f["ruleId"] <= "GPW-049"})) or "none")' "$STEP_DIR/scan.json")"
  # What the exporter serves for MIG instances, which TELEMETRY.md has not seen.
  kc -n "$GPU_NS" rollout status ds/nvidia-dcgm-exporter --timeout=120s || true
  kc get --raw "/api/v1/namespaces/$GPU_NS/services/nvidia-dcgm-exporter:9400/proxy/metrics" >"$STEP_DIR/dcgm-mig-metrics.txt" || note "could not read the exporter"

  # Seven slices: writer and reader meet on one only by luck, so both PASS and
  # INCONCLUSIVE are right answers here.
  mig_b1 "$STEP_DIR/b1-seven.json" --reader-tries 7
  case "$VRC" in
    0) seven=PASS ;;
    1) fail "b1 LEAK on MIG slices: keep every log" ;;
    4) { b1_is "$STEP_DIR/b1-seven.json" control && b1_is "$STEP_DIR/b1-seven.json" nomatch; } \
         || cant "b1 on seven slices was inconclusive for another reason than the slice, see output.log"
       seven="INCONCLUSIVE, the reader never got the writer's slice" ;;
    *) cant "b1 on seven slices: exit $VRC" ;;
  esac
  note "b1 with seven slices: $seven"

  # One slice over the whole GPU: there is only one place to land, so it must PASS.
  mig_set "$whole" || cant "MIG layout $whole was not applied (state $(node_label nvidia.com/mig.config.state))"
  "$NVIDIA_SMI" -L
  until_ok 240 gpus_are 1 || cant "the node does not advertise one slice"
  mig_b1 "$STEP_DIR/b1-one.json"
  case "$VRC" in
    0) note "b1 with one slice: PASS" ;;
    1) fail "b1 LEAK on a MIG slice: keep every log" ;;
    *) fail "b1 with a single slice did not PASS (exit $VRC): see b1-one.json, the MIG device may not be reported as expected" ;;
  esac
  pass "MIG $small scanned, b1 with seven slices: $seven; b1 on $whole: PASS"
}
