#!/usr/bin/env bash
# Local demo of GPUWarden on a throwaway kind cluster. No GPU is needed.
#
# What it does:
#   1. creates a kind cluster with its own kubeconfig in a temp directory
#      (your default kubeconfig is never read or changed),
#   2. applies lab/e2-tenants.yaml (two clean tenants) and
#      lab/e4-broken.yaml (deliberately weak pods),
#   3. runs `gpuwarden scan --live` and `gpuwarden verify b2 b3 b4`,
#   4. deletes the cluster and the temp directory, also when something fails.
#
# Needs: kind, kubectl and docker (or podman) on this machine, and a built
# binary (make build). Run it from the repository root:
#
#   make build && lab/kind-demo.sh
#
# Notes:
# - B4 (network) only means something when the CNI enforces NetworkPolicy.
#   Recent kind versions ship a kindnet that does; check your kind version
#   (kind 0.24 or newer is a safe bet). If yours does not, B4 will report a
#   leak or be inconclusive, and that is a property of the cluster, not of
#   the probe. You can install Calico or Cilium in kind instead.
# - lab/e4-broken.yaml runs privileged pods. The kind cluster is yours and
#   disposable, which is the only place to use it.
# - B1 (GPU memory) needs a GPU node and is not part of this demo.
#
# Environment: GPUWARDEN (binary, default bin/gpuwarden), CLUSTER (kind cluster
# name, default gpuwarden-demo), KEEP=1 to leave the cluster up.
set -euo pipefail

GPUWARDEN="${GPUWARDEN:-bin/gpuwarden}"
CLUSTER="${CLUSTER:-gpuwarden-demo}"

for tool in kind kubectl; do
  command -v "$tool" >/dev/null 2>&1 || { echo "error: $tool is not installed" >&2; exit 2; }
done
[ -x "$GPUWARDEN" ] || { echo "error: $GPUWARDEN not found, run make build first" >&2; exit 2; }
[ -f lab/e2-tenants.yaml ] && [ -f lab/e4-broken.yaml ] || { echo "error: run this from the repository root" >&2; exit 2; }

# Refuse to touch a cluster that already has this name.
# A list that cannot be read is not an empty one: the cleanup below would delete
# a cluster of this name.
existing=$(kind get clusters) || { echo "error: could not list the kind clusters" >&2; exit 1; }
if grep -qx "$CLUSTER" <<<"$existing"; then
  echo "error: a kind cluster named $CLUSTER already exists; set CLUSTER to another name" >&2
  exit 2
fi

workdir="$(mktemp -d)"
export KUBECONFIG="$workdir/kubeconfig"

cleanup() {
  local rc=$?
  if [ "${KEEP:-0}" = "1" ]; then
    echo "KEEP=1: cluster $CLUSTER left running. Use KUBECONFIG=$KUBECONFIG"
    echo "Delete it with: kind delete cluster --name $CLUSTER --kubeconfig $KUBECONFIG"
    return
  fi
  if ! kind delete cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" >/dev/null 2>&1; then
    echo "the kind cluster $CLUSTER is still there. Look with: docker ps -a --filter name=$CLUSTER-" >&2
    echo "Delete it with: kind delete cluster --name $CLUSTER" >&2
    echo 'Docker may say "could not kill container: tried to kill container, but did not receive an exit' >&2
    echo 'event". Try the delete again later: that has worked.' >&2
    [ "$rc" != 0 ] || rc=1
  fi
  rm -rf "$workdir"
  exit "$rc"
}
trap cleanup EXIT

echo "== creating kind cluster $CLUSTER (kubeconfig: $KUBECONFIG)"
kind create cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" --wait 120s

echo "== applying the lab manifests"
kubectl apply -f lab/e2-tenants.yaml
kubectl apply -f lab/e4-broken.yaml
kubectl -n gpuwarden-e4 wait --for=condition=Ready pod --all --timeout=180s || \
  echo "warning: not every pod in gpuwarden-e4 became ready; the scan can miss rules"

# A scan with findings exits 1 and that is the point of the demo, so do not
# let set -e stop the script.
echo "== scan: tenants (should be clean)"
"$GPUWARDEN" scan --live --cli kubectl --kubeconfig "$KUBECONFIG" --context "kind-$CLUSTER" --namespace tenant-a || echo "(exit $?)"
echo "== scan: broken namespace (should show findings)"
"$GPUWARDEN" scan --live --cli kubectl --kubeconfig "$KUBECONFIG" --context "kind-$CLUSTER" --namespace gpuwarden-e4 || echo "(exit $?)"

node="$(kubectl get nodes -o jsonpath='{.items[0].metadata.name}')"
for probe in b2 b3 b4; do
  echo "== verify $probe"
  if [ "$probe" = "b4" ]; then
    "$GPUWARDEN" verify b4 --cli kubectl --kubeconfig "$KUBECONFIG" --context "kind-$CLUSTER" || echo "(exit $?)"
  else
    "$GPUWARDEN" verify "$probe" --cli kubectl --kubeconfig "$KUBECONFIG" --context "kind-$CLUSTER" --node "$node" || echo "(exit $?)"
  fi
done

echo "== done"
