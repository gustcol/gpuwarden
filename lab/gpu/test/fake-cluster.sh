# shellcheck shell=bash
# shellcheck disable=SC2034,SC2329  # read and called by two-node.sh, which sources this
# Stand-ins for two-node.sh on a two node kind cluster: what a GPU, the device
# plugin, the MIG manager and the DRA driver would do. two-node-kind.sh sets the
# cluster up. A PASS with this file shows that the scripts work, nothing about a
# GPU.
IMAGE_CUDA_PINNED="$IMAGE_BUSYBOX"
BUSY_SH="date -u +%FT%TZ && echo BUSY-START && exec sleep"
SETTLE_S="${SETTLE_S:-8}"
export GPW081_FAKE=1
# kind keeps its volume provisioner outside kube-system; on k3s it is inside.
PLATFORM_NS="$PLATFORM_NS,local-path-storage"

# What the device plugin would advertise for a config key.
fake_offer() { # NODE RESOURCE COUNT
  local other=nvidia.com/gpu.shared
  [ "$2" != nvidia.com/gpu.shared ] || other=nvidia.com/gpu
  kc patch node "$1" --subresource=status --type=merge \
    -p "{\"status\":{\"capacity\":{\"$2\":\"$3\",\"$other\":\"0\"},\"allocatable\":{\"$2\":\"$3\",\"$other\":\"0\"}}}" >/dev/null
}
plugin_key() {
  local res=nvidia.com/gpu strategy=time-slicing
  case "$2" in mps) strategy=mps ;; ts-renamed) res=nvidia.com/gpu.shared ;; esac
  kc label node "$1" "nvidia.com/device-plugin.config=$2" "nvidia.com/gpu.replicas=4" "nvidia.com/gpu.sharing-strategy=$strategy" --overwrite
  fake_offer "$1" "$res" 4
}
wait_node() { until_ok 60 node_offers "$@"; }
sharing_off() {
  local n
  clean_rules
  for n in "$N1" "$N2"; do
    kc label node "$n" nvidia.com/device-plugin.config- nvidia.com/gpu.sharing-strategy- nvidia.com/gpu.replicas=1 --overwrite
    fake_offer "$n" nvidia.com/gpu 1
  done
  kc patch clusterpolicies.nvidia.com/cluster-policy --type merge -p '{"spec":{"devicePlugin":{"config":null}}}'
  kc -n "$GPU_NS" delete configmap gpw-sharing --ignore-not-found
}
mig_layout() {
  local state=success
  case "$2" in *no-such*) state=failed ;; esac
  kc label node "$1" "nvidia.com/mig.config=$2" "nvidia.com/mig.config.state=$state" --overwrite
  # GPU feature discovery then gives the memory of one slice.
  case "$2" in
    all-disabled)
      kc label node "$1" nvidia.com/gpu.memory=81920 nvidia.com/gpu.product=Fake --overwrite
      fake_offer "$1" nvidia.com/gpu 1
      ;;
    all-*)
      kc label node "$1" nvidia.com/gpu.memory=9728 nvidia.com/gpu.product=Fake-MIG-1g --overwrite
      fake_offer "$1" nvidia.com/gpu 7
      ;;
  esac
  [ "$state" = "$3" ]
}
dra_install() { echo "no DRA driver on a cluster without a GPU"; return 1; }
dra_remove() { :; }
# kind has no registry: the image goes into both node containers.
agent_import() {
  local n
  for n in "$N1" "$N2"; do docker exec -i "$n" ctr -n k8s.io images import - <"$1" || return 1; done
}
