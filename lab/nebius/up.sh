#!/usr/bin/env bash
# Create a short-lived Nebius managed Kubernetes cluster with one GPU node.
#
# usage: lab/nebius/up.sh [--yes] [--dry-run] [-h|--help]
#   --yes       do not ask for confirmation (otherwise you type the project id)
#   --dry-run   print the commands that would run, call nothing (no nebius, no kubectl)
#
# Needs PROJECT_ID, SUBNET_ID and ALLOWED_CIDR from the environment or lab/nebius/.env.local.
# Safe to run again: a cluster or node group that already exists by name is reused.
# Exit codes: 0 done, 1 error.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() { sed -n '2,10p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

YES=0
# shellcheck disable=SC2034  # NO_NB is read by lib.sh
while [ $# -gt 0 ]; do
  case "$1" in
    --yes) YES=1 ;;
    --dry-run) DRY_RUN=1; NO_NB=1 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
  shift
done

# --- preflight ---
need jq
if [ "$DRY_RUN" = 1 ]; then
  [ -x "$NEBIUS_BIN" ] || log "note: $NEBIUS_BIN not found (fine for a dry run)"
  command -v kubectl >/dev/null 2>&1 || log "note: kubectl not found (fine for a dry run)"
else
  [ -x "$NEBIUS_BIN" ] || die "nebius CLI not found at $NEBIUS_BIN"
  need kubectl
fi
require_vars PROJECT_ID SUBNET_ID ALLOWED_CIDR
case "$ALLOWED_CIDR" in
  0.0.0.0/0|::/0) die "ALLOWED_CIDR is open to the world, refusing. Use your own address as a /32." ;;
  */*) ;;
  *) die "ALLOWED_CIDR must be a CIDR such as <address>/32" ;;
esac
case "$SPOT" in 0|1) ;; *) die "SPOT must be 0 or 1" ;; esac
case "$MAX_HOURS" in ''|*[!0-9]*) die "MAX_HOURS must be a whole number of hours" ;; esac
case "$BOOT_GIB" in ''|*[!0-9]*) die "BOOT_GIB must be a whole number" ;; esac
case "$GPU_PRESET" in [0-9]*gpu*) ;; *) die "GPU_PRESET should look like 1gpu-<cpu>-<mem>, got: $GPU_PRESET" ;; esac
GPU_COUNT="${GPU_PRESET%%gpu*}"

# --- the plan, in plain words ---
if [ "$SPOT" = 1 ]; then PRICING="spot (preemptible, can be taken away)"; else PRICING="on-demand"; fi
echo "About to create, in the project you configured:"
echo "  cluster     $CLUSTER_NAME   (Kubernetes $K8S_VERSION, $ETCD_SIZE etcd, public endpoint limited to $ALLOWED_CIDR)"
echo "  node group  $NODEGROUP_NAME   (1 node, $GPU_PLATFORM / $GPU_PRESET, drivers $DRIVERS_PRESET, $PRICING, ${BOOT_GIB} GiB boot disk, public IP: $NODE_PUBLIC_IP)"
echo "  kubeconfig  $KUBECONFIG_FILE   (mode 600; ~/.kube/config is never touched)"
echo "  lifetime    plan for at most $MAX_HOURS hours; nothing deletes it for you, run down.sh"
if [ -n "$PRICE_PER_GPU_HOUR" ]; then
  est="$(awk -v p="$PRICE_PER_GPU_HOUR" -v g="$GPU_COUNT" -v h="$MAX_HOURS" 'BEGIN{printf "%.2f", p*g*h}')"
  echo "  cost        roughly USD $est for $GPU_COUNT GPU x $MAX_HOURS h at $PRICE_PER_GPU_HOUR/GPU-hour (GPU only; control plane, disk and public IP come on top)"
else
  echo "  cost        unknown: check the live price for $GPU_PLATFORM first and set PRICE_PER_GPU_HOUR to get an estimate"
fi
echo

if [ "$DRY_RUN" != 1 ] && [ "$YES" != 1 ]; then
  [ -t 0 ] || die "no terminal to ask on. Use --yes if you really mean it."
  printf 'Type the project id to confirm: ' >&2
  read -r ANS
  [ "$ANS" = "$PROJECT_ID" ] || die "that does not match the configured project id, nothing created"
fi

# --- cluster ---
CLUSTER_ID=""
if [ "$DRY_RUN" = 1 ]; then
  CLUSTER_ID="<cluster-id>"
else
  init_state
  [ -n "$(state_get START_EPOCH)" ] || state_set START_EPOCH "$(date +%s)"
  [ -n "$(state_get START_UTC)" ] || state_set START_UTC "$(date -u +%FT%TZ)"
  CLUSTER_ID="$(cluster_id)" || die "cannot look up the cluster, not creating anything"
fi

if [ -n "$CLUSTER_ID" ] && [ "$DRY_RUN" != 1 ]; then
  log "== cluster $CLUSTER_NAME already exists ($CLUSTER_ID), reusing it"
else
  log "== creating cluster $CLUSTER_NAME"
  nb_mut mk8s cluster create \
    --parent-id "$PROJECT_ID" \
    --name "$CLUSTER_NAME" \
    --control-plane-subnet-id "$SUBNET_ID" \
    --control-plane-version "$K8S_VERSION" \
    --control-plane-endpoints-public-endpoint=true \
    --control-plane-endpoints-public-endpoint-allowed-cidrs "$ALLOWED_CIDR" \
    --control-plane-etcd-cluster-size "$ETCD_SIZE" \
    --labels "purpose=gpuwarden-lab"
  if [ "$DRY_RUN" != 1 ]; then
    CLUSTER_ID="$(cluster_id)" || die "cannot look up the cluster after create"
    [ -n "$CLUSTER_ID" ] || die "cluster create returned but the cluster is not there"
  fi
fi
if [ "$DRY_RUN" != 1 ]; then
  state_set CLUSTER_ID "$CLUSTER_ID"
  log "== waiting for the cluster to be RUNNING (up to $CLUSTER_TIMEOUT_MIN min)"
  t0=$SECONDS
  while :; do
    st="$(cluster_state)" || st="lookup-error"
    [ "$st" = RUNNING ] && break
    [ $((SECONDS - t0)) -lt $((CLUSTER_TIMEOUT_MIN * 60)) ] || die "cluster not RUNNING after $CLUSTER_TIMEOUT_MIN min (last state: ${st:-none}). Run status.sh; down.sh cleans up."
    log "   cluster: ${st:-none}"
    sleep 15
  done
fi

# --- node group ---
NG_ID=""
if [ "$DRY_RUN" = 1 ]; then
  NG_ID=""
else
  NG_ID="$(ng_id "$CLUSTER_ID")" || die "cannot look up the node group, not creating anything"
fi

if [ -n "$NG_ID" ]; then
  log "== node group $NODEGROUP_NAME already exists ($NG_ID), reusing it"
else
  log "== creating node group $NODEGROUP_NAME"
  NG_ARGS=(
    --parent-id "$CLUSTER_ID"
    --name "$NODEGROUP_NAME"
    --fixed-node-count 1
    --template-resources-platform "$GPU_PLATFORM"
    --template-resources-preset "$GPU_PRESET"
    --template-gpu-settings-drivers-preset "$DRIVERS_PRESET"
    --template-boot-disk-size-gibibytes "$BOOT_GIB"
    --labels "purpose=gpuwarden-lab"
  )
  if [ "$SPOT" = 1 ]; then
    NG_ARGS+=(--template-preemptible --template-follows-spot-price=true)
  else
    NG_ARGS+=(--template-on-demand=true)
  fi
  if [ "$NODE_PUBLIC_IP" = 1 ]; then
    NG_ARGS+=(--template-network-interfaces '[{"public_ip_address":{}}]')
  fi
  nb_mut mk8s node-group create "${NG_ARGS[@]}"
  if [ "$DRY_RUN" != 1 ]; then
    NG_ID="$(ng_id "$CLUSTER_ID")" || die "cannot look up the node group after create"
    [ -n "$NG_ID" ] || die "node group create returned but the node group is not there"
  fi
fi
if [ "$DRY_RUN" != 1 ]; then
  state_set NODEGROUP_ID "$NG_ID"
  log "== waiting for the node group to be RUNNING (up to $NODE_TIMEOUT_MIN min)"
  t0=$SECONDS
  while :; do
    st="$(ng_state "$CLUSTER_ID")" || st="lookup-error"
    [ "$st" = RUNNING ] && break
    [ $((SECONDS - t0)) -lt $((NODE_TIMEOUT_MIN * 60)) ] || die "node group not RUNNING after $NODE_TIMEOUT_MIN min (last state: ${st:-none}). If SPOT=1, capacity may be short; see docs/NEBIUS.md."
    log "   node group: ${st:-none}"
    sleep 20
  done
fi

# --- kubeconfig ---
log "== writing the kubeconfig"
if [ "$DRY_RUN" != 1 ]; then init_state; fi
nb_mut mk8s cluster get-credentials --id "$CLUSTER_ID" --external \
  --kubeconfig "$KUBECONFIG_FILE" --context-name "$NAME_PREFIX" --force
if [ "$DRY_RUN" = 1 ]; then
  echo
  echo "Dry run: nothing was created and nothing was called."
  exit 0
fi
chmod 600 "$KUBECONFIG_FILE"
state_set KUBECONFIG_PATH "$KUBECONFIG_FILE"

# --- node Ready ---
log "== waiting for the node to be Ready (up to $NODE_TIMEOUT_MIN min)"
t0=$SECONDS
while :; do
  n="$(kc get nodes --no-headers 2>/dev/null | wc -l | tr -d ' ')" || n=0
  [ "${n:-0}" -ge 1 ] && break
  [ $((SECONDS - t0)) -lt $((NODE_TIMEOUT_MIN * 60)) ] || die "no node registered after $NODE_TIMEOUT_MIN min"
  log "   no node yet"
  sleep 15
done
kc wait --for=condition=Ready node --all --timeout=600s
echo
kc get nodes -o wide
gpus="$(kc get nodes -o json | jq -r '[.items[].status.allocatable["nvidia.com/gpu"] // "0" | tonumber] | add')"
echo
if [ "${gpus:-0}" -ge 1 ]; then
  echo "allocatable nvidia.com/gpu: $gpus"
else
  echo "WARNING: the node advertises no nvidia.com/gpu. T5 and T6 need it. Install the GPU Operator or device plugin as in the"
  echo "Nebius docs (see docs/NEBIUS.md, prerequisites), then check again with: kubectl --kubeconfig $KUBECONFIG_FILE describe node"
fi
echo
echo "Ready. Elapsed so far: $(fmt_hm "$(elapsed_seconds)"). Budget: ${MAX_HOURS}h."
echo "Next: lab/nebius/run-tests.sh   Always finish with: lab/nebius/down.sh"
