#!/usr/bin/env bash
# Rehearsal of slurm-cluster.sh without rented machines: four systemd containers
# on a network of their own, with a made-up GPU, and a fifth one that plays the
# operator. It tries the scripts, Slurm, pam_slurm_adopt and the recordings, and
# nothing about a GPU or its driver. Needs Docker 28 or newer and cgroup v2.
#
#   slurm-lab-containers.sh up [GPUWARDEN [NODE]]  build and start; linux binaries, NODE for collect-node
#   slurm-lab-containers.sh drive ARGS...    slurm-drive.sh in the operator container
#   slurm-lab-containers.sh results DIR      copy the results here
#   slurm-lab-containers.sh down             remove the containers, network and image
#
# The containers are not --privileged, but SYS_ADMIN with no seccomp or AppArmor
# profile is close to it: use a machine where that is acceptable.
set -euo pipefail
PREFIX=gw-slurmlab
NODES="ctl login gpu1 gpu2"
LABEL=gpw-lab=slurm-rehearsal

down() {
  # Only what carries the label of this script.
  local ids
  ids="$(docker ps -aq --filter "label=$LABEL")" || { echo "could not list the containers, nothing was deleted" >&2; return 1; }
  # shellcheck disable=SC2086 # a list of ids
  [ -z "$ids" ] || docker rm -f $ids >/dev/null
  ids="$(docker network ls -q --filter "label=$LABEL")" || return 1
  # shellcheck disable=SC2086 # a list of ids
  [ -z "$ids" ] || docker network rm $ids >/dev/null
  ids="$(docker image ls -q --filter "label=$LABEL")" || return 1
  # shellcheck disable=SC2086 # a list of ids
  [ -z "$ids" ] || docker image rm $ids >/dev/null
}

up() {
  local bin="${1:-}" node_bin="${2:-}" n mem cpus ip root hosts=""
  root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
  docker build -q --label "$LABEL" -t "$PREFIX-img" - <<'DOCKERFILE'
FROM ubuntu:24.04
ENV container=docker
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
    systemd systemd-sysv dbus openssh-server libpam-systemd iproute2 iputils-ping kmod sudo tzdata curl ca-certificates python3 && \
    systemctl enable ssh && systemctl disable ssh.socket || true
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
DOCKERFILE
  docker network create --label "$LABEL" "$PREFIX-net" >/dev/null
  docker run -d --label "$LABEL" --name "$PREFIX-admin" --network "$PREFIX-net" --memory 1g --cpus 2 --tmpfs /run --tmpfs /run/lock \
    --cap-add SYS_ADMIN --security-opt writable-cgroups=true --security-opt seccomp=unconfined --security-opt apparmor=unconfined "$PREFIX-img" >/dev/null
  docker exec "$PREFIX-admin" sh -c 'mkdir -p -m 700 /root/.ssh /work/kit && ssh-keygen -q -t ed25519 -N "" -C gpw-rehearsal -f /root/.ssh/id_ed25519'
  for n in $NODES; do
    case "$n" in ctl) mem=8g cpus=6 ;; *) mem=3g cpus=2 ;; esac
    docker run -d --label "$LABEL" --name "$PREFIX-$n" --hostname "rented-$n" --network "$PREFIX-net" --memory "$mem" --cpus "$cpus" \
      --cgroupns=private --security-opt writable-cgroups=true --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
      --security-opt systempaths=unconfined --cap-add SYS_ADMIN --cap-add NET_ADMIN --cap-add BPF --cap-add PERFMON --cap-add SYS_RESOURCE --cap-add SYS_NICE --cap-add SYS_PTRACE \
      --tmpfs /run --tmpfs /run/lock --device-cgroup-rule "c 1:7 rwm" "$PREFIX-img" >/dev/null
    docker exec "$PREFIX-$n" sh -c 'mkdir -p -m 700 /root/.ssh'
    docker exec "$PREFIX-admin" cat /root/.ssh/id_ed25519.pub | docker exec -i "$PREFIX-$n" sh -c 'cat >/root/.ssh/authorized_keys' 
    ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$PREFIX-$n")"
    hosts="$hosts$(printf '%s' "$n" | tr '[:lower:]' '[:upper:]')=$ip"$'\n'
  done
  tar -C "$root" --exclude='./.?*' --exclude=bin --exclude=results -c . | docker exec -i "$PREFIX-admin" tar -x -C /work/kit
  [ -z "$bin" ] || docker cp "$bin" "$PREFIX-admin:/work/gpuwarden"
  [ -z "$node_bin" ] || docker cp "$node_bin" "$PREFIX-admin:/work/gpuwarden-node"
  {
    printf '%sFAKE_GPU=1\nCASE_SCALE=20\nDEADLINE=0\nLAB_NO_TMPFS=1\nRESULTS_DIR=/work/results\n' "$hosts"
    [ -z "$bin" ] || printf 'GPUWARDEN_BIN=/work/gpuwarden\nGPUWARDEN_SHA256=%s\n' "$(sha256sum "$bin" | cut -d' ' -f1)"
    [ -z "$node_bin" ] || printf 'GPUWARDEN_NODE_BIN=/work/gpuwarden-node\nGPUWARDEN_NODE_SHA256=%s\n' "$(sha256sum "$node_bin" | cut -d' ' -f1)"
  } | docker exec -i "$PREFIX-admin" sh -c 'cat >/work/hosts'
  docker exec "$PREFIX-admin" cat /work/hosts
}

case "${1:-}" in
  up) up "${2:-}" "${3:-}" ;;
  drive) shift; docker exec -e POLL_S="${POLL_S:-5}" "$PREFIX-admin" bash /work/kit/lab/gpu/slurm-drive.sh /work/hosts "$@" ;;
  results) mkdir -p "${2:?usage: $0 results DIR}"; docker cp "$PREFIX-admin:/work/results/." "$2" ;;
  down) down ;;
  *) echo "usage: $0 up [GPUWARDEN [NODE]] | drive ARGS... | results DIR | down" >&2; exit 2 ;;
esac
