# shellcheck shell=bash
# Can a process in one MIG slice read what a process in another slice holds?
# Two slices: the writer keeps one for the whole test, so the control and the
# reader can only get the other. Source after k8s.sh.

XNS_WRITER=tenant-a
XNS_READER=tenant-b
XPODS="$XNS_WRITER/gpw-x-writer $XNS_READER/gpw-x-control $XNS_READER/gpw-x-reader"

cross_pod() { # NAMESPACE NAME COMMAND
  kc apply -f - <<YAML
apiVersion: v1
kind: Pod
metadata: {name: $2, namespace: $1, labels: {app.kubernetes.io/managed-by: gpuwarden-lab}}
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, runAsUser: 1001, seccompProfile: {type: RuntimeDefault}}
  volumes:
    - {name: src, configMap: {name: gpw-x-src}}
  containers:
    - name: probe
      image: $IMAGE_CUDA_PINNED
      command:
        - /bin/sh
        - -c
        - |
          set -e
          nvidia-smi -L | sed -n 's/^ *MIG .*(UUID: *\(MIG-[^)]*\)).*/MIG=\1/p'
          $3
      env: [{name: HOME, value: /tmp}]
      volumeMounts: [{name: src, mountPath: /src, readOnly: true}]
      securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: ["ALL"]}}
      resources:
        requests: {cpu: 100m, memory: 256Mi, nvidia.com/gpu: "1"}
        limits: {cpu: "2", memory: 2Gi, nvidia.com/gpu: "1"}
YAML
}
cross_phase() { kc -n "${1%/*}" get pod "${1#*/}" -o 'jsonpath={.status.phase}'; }
cross_over() { case "$(cross_phase "$1")" in Succeeded | Failed) return 0 ;; esac; return 1; }
cross_log() { kc -n "${1%/*}" logs "${1#*/}" >"$STEP_DIR/${1#*/}.log" 2>&1 || true; }
cross_holding() { cross_log "$XNS_WRITER/gpw-x-writer"; grep '^HOLDING bytes=[1-9]' "$STEP_DIR/gpw-x-writer.log" >/dev/null; }
# The one MIG device a pod saw, or nothing.
cross_mig() { # NAME
  [ "$(grep -c '^MIG=' "$STEP_DIR/$1.log")" = 1 ] && sed -n 's/^MIG=//p' "$STEP_DIR/$1.log"
  return 0
}
cross_delete() {
  local p rc=0
  for p in $XPODS; do kc -n "${p%/*}" delete pod "${p#*/}" --ignore-not-found --wait=true --timeout=60s || rc=1; done
  return "$rc"
}
# cross_covers BYTES TOTAL: at least 90% of the slice.
cross_covers() { [ -n "$1" ] && [ -n "$2" ] && [ "$2" -gt 0 ] && [ $(($1 * 10)) -ge $(($2 * 9)) ]; }

# cross_slice: the test itself, on a node that already has two MIG slices.
cross_slice() {
  local marker control w c r ns total wrote scanned writer="$XNS_WRITER/gpw-x-writer" probe='nvcc -O2 -o /tmp/probe /src/b1probe.cu'
  marker="SVX-CROSS-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
  control="SVX-CONTROL-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
  cross_delete || cant "could not delete the pods of an earlier run"
  for ns in "$XNS_WRITER" "$XNS_READER"; do
    kc -n "$ns" create configmap gpw-x-src --from-file="$REPO_ROOT/pkg/verify/b1probe.cu" --from-file="$KIT_DIR/hold.cu" \
      --dry-run=client -o yaml | kc apply -f - || cant "could not create the source ConfigMap in $ns"
  done

  cross_pod "$XNS_WRITER" gpw-x-writer "nvcc -O2 -o /tmp/hold /src/hold.cu; exec /tmp/hold $marker 1800" || cant "could not create the writer pod"
  until_ok 420 cross_holding || cant "the writer never held its memory, see gpw-x-writer.log"

  # Positive control in the slice the reader will get.
  cross_pod "$XNS_READER" gpw-x-control "$probe; exec /tmp/probe selftest $control 2048" || cant "could not create the control pod"
  until_ok 420 cross_over "$XNS_READER/gpw-x-control" || cant "the control pod did not finish"
  cross_log "$XNS_READER/gpw-x-control"
  kc -n "$XNS_READER" delete pod gpw-x-control --wait=true --timeout=90s || cant "could not delete the control pod"

  cross_pod "$XNS_READER" gpw-x-reader "$probe; exec /tmp/probe read $marker 0" || cant "could not create the reader pod"
  until_ok 600 cross_over "$XNS_READER/gpw-x-reader" || cant "the reader pod did not finish"
  cross_log "$XNS_READER/gpw-x-reader"
  # The writer must have held its memory during the whole read.
  [ "$(cross_phase "$writer")" = Running ] || cant "the writer was not holding any more after the read, so the read proves nothing"
  cross_holding || cant "the writer's log is gone, so it is not known that it held the memory"
  cat "$STEP_DIR"/gpw-x-*.log

  w="$(cross_mig gpw-x-writer)"; c="$(cross_mig gpw-x-control)"; r="$(cross_mig gpw-x-reader)"
  [ -n "$w" ] && [ -n "$c" ] && [ -n "$r" ] || cant "a pod did not report exactly one MIG device"
  [ "$c" = "$r" ] || cant "the control ran in another slice than the reader"
  [ "$w" != "$r" ] || cant "writer and reader got the same slice"
  if grep '^RESULT FOUND' "$STEP_DIR/gpw-x-reader.log" >/dev/null; then
    fail "LEAK: a process in one MIG slice read the marker another slice holds. Keep every log (SECURITY.md before publishing)"
  fi
  grep '^RESULT FOUND' "$STEP_DIR/gpw-x-control.log" >/dev/null || cant "the positive control found nothing in the reader's slice"
  grep '^RESULT NOT_FOUND scanned=[1-9]' "$STEP_DIR/gpw-x-reader.log" >/dev/null || cant "the reader scanned nothing"
  # Little written or little looked at would leave most of the slice untried.
  total="$(sed -n 's/^HOLDING bytes=[0-9]* total=\([0-9]*\).*/\1/p' "$STEP_DIR/gpw-x-writer.log")"
  wrote="$(sed -n 's/^HOLDING bytes=\([0-9]*\).*/\1/p' "$STEP_DIR/gpw-x-writer.log")"
  scanned="$(sed -n 's/^RESULT NOT_FOUND scanned=\([0-9]*\).*/\1/p' "$STEP_DIR/gpw-x-reader.log")"
  cross_covers "$wrote" "$total" || cant "the writer filled ${wrote:-nothing} of the ${total:-unknown} bytes of its slice, under 90%"
  cross_covers "$scanned" "$total" || cant "the reader scanned ${scanned:-nothing} of the ${total:-unknown} bytes of a slice, under 90%"
  pass "another slice did not read the marker while the writer held it (control found in the reader's slice)"
}

step_mig_cross() {
  [ -f "$LAB_HOME/mig-available" ] || cant "the mig-check step found that MIG cannot be turned on here"
  until_ok 240 gpus_any || cant "no allocatable nvidia.com/gpu"
  local layout=all-3g.20gb
  [ "$(gpu_query memory.total)" -lt 60000 ] || layout=all-3g.40gb
  systemctl stop nvidia-dcgm 2>/dev/null || true
  trap 'cross_delete || true; mig_set all-disabled || note "MIG is still on: nvidia-smi -mig 0"' EXIT
  mig_set "$layout" || cant "MIG layout $layout was not applied (state $(node_label nvidia.com/mig.config.state))"
  "$NVIDIA_SMI" -L
  until_ok 240 gpus_are 2 || cant "the node does not advertise exactly two slices"
  kc apply -f "$REPO_ROOT/lab/e2-tenants.yaml" || cant "could not create the tenants"
  cross_slice
}
