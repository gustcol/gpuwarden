#!/usr/bin/env bash
# Deletes what up.sh made, and nothing else.
set -u
# shellcheck source=env.sh
. ./env.sh
# Docker can fail to stop a busy node and succeed a minute later.
for try in 1 2 3 4 5; do
  kind delete cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG_FILE" && break
  [ "$try" -lt 5 ] || die "cluster $CLUSTER is still there"
  sleep 60
done
docker rm -f gw-lab-sink gw-lab-laptop gw-lab-elsewhere >/dev/null 2>&1
docker network rm gw-lab-outside gw-lab-home gw-lab-away >/dev/null 2>&1
rm -f "$KUBECONFIG_FILE"
