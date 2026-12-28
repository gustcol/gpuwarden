#!/usr/bin/env bash
# Deletes what up.sh made, and nothing else.
set -u
# shellcheck source=env.sh
. ./env.sh
# The cluster has no label, so up.sh leaves a mark when it creates it.
if [ -e "$WORK/made-cluster" ]; then
  # Docker can fail to stop a busy node and succeed a minute later.
  for try in 1 2 3 4 5; do
    kind delete cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG_FILE" && break
    [ "$try" -lt 5 ] || die "cluster $CLUSTER is still there"
    sleep 60
  done
  rm -f "$WORK/made-cluster" "$KUBECONFIG_FILE"
else
  echo "no mark of up.sh in $WORK, so cluster $CLUSTER is left. If it is this lab's: kind delete cluster --name $CLUSTER" >&2
fi
# Containers and networks by the label up.sh gave them.
ids="$(docker ps -aq --filter label=gpw-lab=abuse)" || die "could not list the containers, nothing else was deleted"
# shellcheck disable=SC2086 # a list of ids
[ -z "$ids" ] || docker rm -f $ids >/dev/null
ids="$(docker network ls -q --filter label=gpw-lab=abuse)" || die "could not list the networks"
# shellcheck disable=SC2086 # a list of ids
[ -z "$ids" ] || docker network rm $ids >/dev/null
echo "Of an older run without labels, by hand: docker rm -f gw-lab-sink gw-lab-laptop gw-lab-elsewhere; docker network rm gw-lab-outside gw-lab-home gw-lab-away"
