#!/usr/bin/env bash
# Copyright 2026 Brainiacs B.V.
# SPDX-License-Identifier: Apache-2.0
#
# Experiment B2, shared memory: a writer pod in one tenant leaves a marker in
# /dev/shm; a reader pod in another tenant looks for it on the same node.
#
#   isolated  each pod gets its own in-memory /dev/shm. The reader must NOT
#             find the marker. Finding it is a real isolation failure.
#   broken    both pods mount the node's /dev/shm (positive control). The
#             reader MUST find the marker. Not finding it means the probe is
#             blind and its "isolated" result proves nothing.
#
# `gpuwarden verify b2` replaces this script and does the same checks; this one
# stays until the Go probe has run on every lab platform.
#
# Usage: NODE=<node name> lab/b2-shm-probe.sh isolated|broken
# Works on Kubernetes and OpenShift. CLI=oc|kubectl overrides the auto-detected CLI.
#
# Namespaces: isolated mode uses tenant-a and tenant-b (apply lab/e2-tenants.yaml
# first). Broken mode uses gpuwarden-e4, the only namespace that gets privileged
# pods. The script touches nothing outside those three.
#
# LAB ONLY. The broken mode runs privileged pods that touch the node's
# /dev/shm. Never run it on a cluster that carries anyone else's work.
# NOT YET RUN ON A REAL CLUSTER: treat the first runs as a test of this script.
set -euo pipefail

MODE="${1:-}"
if [ -z "${CLI:-}" ]; then
  if command -v oc >/dev/null 2>&1; then CLI=oc; else CLI=kubectl; fi
fi
# OpenShift is detected by its API, not by which CLI is installed. Capture the
# output first: with pipefail, a failing api-resources would otherwise be
# hidden or, worse, abort the script inside the pipeline.
API_OUT="$("$CLI" api-resources --api-group=security.openshift.io 2>/dev/null || true)"
IS_OPENSHIFT=no
if grep -q securitycontextconstraints <<<"$API_OUT"; then
  IS_OPENSHIFT=yes
fi
NODE="${NODE:?set NODE to the node both pods must run on}"
# Pinned on purpose: a moving tag would make results hard to compare.
IMAGE="${IMAGE:-registry.access.redhat.com/ubi9/ubi-minimal:9.5}"
case "$IMAGE" in
  *:latest|*:) echo "IMAGE must not use :latest" >&2; exit 2 ;;
  *:*) ;;
  *) echo "IMAGE must carry an explicit tag: $IMAGE" >&2; exit 2 ;;
esac
MARKER="gpuwarden-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
FILE="/dev/shm/${MARKER}"

case "$MODE" in
  isolated) NS_W=tenant-a; NS_R=tenant-b ;;
  broken)   NS_W=gpuwarden-e4; NS_R=gpuwarden-e4 ;;
  *) echo "usage: NODE=<node> $0 isolated|broken" >&2; exit 2 ;;
esac

volume() {
  if [ "$MODE" = broken ]; then
    printf '    - name: shm\n      hostPath: {path: /dev/shm}\n'
  else
    printf '    - name: shm\n      emptyDir: {medium: Memory, sizeLimit: 64Mi}\n'
  fi
}

# Container security context. Isolated mode must pass Pod Security "restricted"
# and the OpenShift restricted-v2 SCC. runAsUser is only set on plain
# Kubernetes: restricted-v2 assigns the UID itself and rejects one outside the
# namespace range.
security() {
  if [ "$MODE" = broken ]; then
    printf '      securityContext: {privileged: true}\n'
  else
    printf '      securityContext:\n'
    printf '        runAsNonRoot: true\n'
    if [ "$IS_OPENSHIFT" = no ]; then printf '        runAsUser: 1001\n'; fi
    printf '        allowPrivilegeEscalation: false\n'
    printf '        seccompProfile: {type: RuntimeDefault}\n'
    printf '        capabilities: {drop: [ALL]}\n'
  fi
}

# The tenant ResourceQuota counts limits, and rejects pods that have none.
resources() {
  printf '      resources:\n'
  printf '        requests: {cpu: 50m, memory: 64Mi}\n'
  printf '        limits: {cpu: 100m, memory: 128Mi}\n'
}

pod() { # name namespace shell-command
  cat <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $1
  namespace: $2
  labels: {app.kubernetes.io/part-of: gpuwarden-b2}
spec:
  nodeName: ${NODE}
  restartPolicy: Never
  containers:
    - name: probe
      image: ${IMAGE}
      command: ["/bin/sh", "-c", "$3"]
$(security)
$(resources)
      volumeMounts:
        - {name: shm, mountPath: /dev/shm}
  volumes:
$(volume)
EOF
}

PROBE_PODS="b2-writer b2-reader b2-clean"

# Delete this script's own pods, in the namespaces it owns, and wait until they
# are gone. A leftover pod from an earlier run would make `apply` a no-op or
# fail on an immutable field.
delete_probe_pods() { # wait-flag
  local ns
  for ns in $(printf '%s\n' "$NS_W" "$NS_R" | sort -u); do
    # shellcheck disable=SC2086 # PROBE_PODS is a list of names on purpose
    "$CLI" delete pod $PROBE_PODS -n "$ns" --ignore-not-found --wait="$1" --timeout=60s >/dev/null 2>&1 || true
  done
}

cleanup() {
  delete_probe_pods false
  if [ "$MODE" = broken ]; then
    # The marker lives on the node in broken mode: remove it.
    pod b2-clean "$NS_W" "rm -f ${FILE}" | "$CLI" apply -f - >/dev/null 2>&1 || true
    "$CLI" wait pod/b2-clean -n "$NS_W" --for=jsonpath='{.status.phase}'=Succeeded --timeout=60s >/dev/null 2>&1 || true
    "$CLI" delete pod b2-clean -n "$NS_W" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  fi
}
# The pods are deleted by name, so one of that name without the script's label
# stops the run before anything is created or deleted.
for ns in $(printf '%s\n' "$NS_W" "$NS_R" | sort -u); do
  for name in $PROBE_PODS; do
    found="$("$CLI" get pod "$name" -n "$ns" --ignore-not-found -o 'jsonpath={.metadata.name}:{.metadata.labels.app\.kubernetes\.io/part-of}')" ||
      { echo "cannot tell whether pod $ns/$name exists, nothing was changed" >&2; exit 2; }
    [ -z "$found" ] || [ "$found" = "$name:gpuwarden-b2" ] ||
      { echo "pod $ns/$name exists and is not this script's, nothing was changed. Delete it, if it is yours: $CLI delete pod $name -n $ns" >&2; exit 2; }
  done
done
trap cleanup EXIT

# Wait for a pod to finish. On failure show why, which is almost always
# admission, scheduling or an image pull problem.
wait_done() { # pod namespace
  if ! "$CLI" wait "pod/$1" -n "$2" --for=jsonpath='{.status.phase}'=Succeeded --timeout=120s; then
    echo "--- $1 did not finish: describe ---" >&2
    "$CLI" describe pod "$1" -n "$2" >&2 || true
    echo "--- $1 logs ---" >&2
    "$CLI" logs "$1" -n "$2" >&2 || true
    exit 1
  fi
}

if [ "$MODE" = broken ]; then
  "$CLI" get namespace gpuwarden-e4 >/dev/null 2>&1 || "$CLI" create namespace gpuwarden-e4
  # Let this lab namespace run privileged pods.
  # Kubernetes: Pod Security Admission label. OpenShift: the privileged SCC too.
  "$CLI" label namespace gpuwarden-e4 --overwrite \
    pod-security.kubernetes.io/enforce=privileged \
    pod-security.kubernetes.io/warn=privileged >/dev/null
  if [ "$IS_OPENSHIFT" = yes ]; then
    # A rolebinding to the SCC's cluster role works with oc and kubectl alike.
    # Create it only when missing: the "already exists" wording differs between
    # server and client side errors, so don't parse it.
    if ! "$CLI" get rolebinding gpuwarden-e4-scc-privileged -n gpuwarden-e4 >/dev/null 2>&1; then
      "$CLI" create rolebinding gpuwarden-e4-scc-privileged \
        --clusterrole=system:openshift:scc:privileged \
        --serviceaccount=gpuwarden-e4:default -n gpuwarden-e4 >/dev/null
    fi
  fi
else
  for ns in "$NS_W" "$NS_R"; do
    "$CLI" get namespace "$ns" >/dev/null 2>&1 ||
      { echo "namespace $ns not found: apply lab/e2-tenants.yaml first" >&2; exit 1; }
  done
fi

delete_probe_pods true

echo "mode=${MODE} node=${NODE} cli=${CLI} openshift=${IS_OPENSHIFT} marker=${MARKER}"

pod b2-writer "$NS_W" "echo ${MARKER} > ${FILE} && echo written" | "$CLI" apply -f -
wait_done b2-writer "$NS_W"

pod b2-reader "$NS_R" "if [ -f ${FILE} ]; then echo FOUND; else echo NOT_FOUND; fi" | "$CLI" apply -f -
wait_done b2-reader "$NS_R"
RESULT="$("$CLI" logs b2-reader -n "$NS_R" | tail -n1)"

echo "reader says: ${RESULT}"
case "${MODE}:${RESULT}" in
  isolated:NOT_FOUND) echo "PASS: no leak through /dev/shm between tenant-a and tenant-b" ;;
  isolated:FOUND)     echo "FAIL: tenant-b read tenant-a's marker. Isolation is broken."; exit 1 ;;
  broken:FOUND)       echo "PASS: positive control works, the probe can see a leak when there is one" ;;
  broken:NOT_FOUND)   echo "FAIL: positive control did not leak. The probe is blind; fix it before trusting 'isolated'."; exit 1 ;;
  *)                  echo "FAIL: unexpected reader output"; exit 1 ;;
esac
