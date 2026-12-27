#!/usr/bin/env bash
# One node of the two node session: two-node.sh runs this on both VMs, on the
# second one over SSH. Run as root.
#   node.sh info | prereqs | driver | fetch | toolkit | wg-key | wg-up ADDR PEERKEY PEERIP
#   node.sh wg-mesh ADDR[,ADDR] "PUBKEY|PEERIP|ALLOWED"...   (ALLOWED: comma list)
#   node.sh firewall PEERIP[,PEERIP] | firewall-keep | firewall-check | firewall-off
#     SSH_FROM=CIDR[,CIDR] also limits SSH to those and the peers.
#   node.sh k3s-agent SERVER NODEIP NAME   (the join token on stdin)
#   node.sh pull | import FILE
set -euo pipefail
NODE_KIT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
. "$NODE_KIT/lib.sh"
# shellcheck source=common.sh
. "$KIT_DIR/common.sh"
# shellcheck source=gpu.sh
. "$KIT_DIR/gpu.sh"
# shellcheck source=k8s.sh
. "$KIT_DIR/k8s.sh"

# The step functions of the kit want a folder for their notes.
export STEP_DIR="${STEP_DIR:-$LAB_HOME/node-step}"
WG_IF=gpw0
WG_PORT="${WG_PORT:-51820}"
FW_TABLE=gpw_lab
FW_REVERT_S="${FW_REVERT_S:-180}"

# The interface that reaches the other node from outside.
public_if() { ip -o route get "$1" | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1; }

node_info() {
  local ram
  ram="$(awk '/^MemTotal:/ {printf "%d", $2/1024/1024}' /proc/meminfo)"
  echo "os=$(os_release ID) $(os_release VERSION_ID)"
  echo "arch=$(uname -m)"
  echo "ram_gib=$ram"
  echo "disk_gib=$(($(df -Pk "$LAB_HOME" | awk 'NR==2 {print $4}') / 1024 / 1024))"
  echo "gpu=$(if driver_works; then gpu_query name; elif gpu_on_pci; then echo "no driver"; else echo none; fi)"
  if { have k3s || have kubelet; } && [ ! -f "$LAB_HOME/k3s-installed" ]; then echo "kubernetes=foreign"; fi
}

node_prereqs() {
  systemctl stop unattended-upgrades apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
  apt_install jq curl ca-certificates iproute2 pciutils wireguard-tools nftables
}

node_driver() {
  if driver_works; then echo "driver $(gpu_query driver_version) was already there"; return 0; fi
  gpu_on_pci || die "no NVIDIA GPU on the PCI bus"
  install_driver
  if grep -q '^nouveau ' /proc/modules; then modprobe -r nouveau || echo "nouveau could not be unloaded"; fi
  modprobe nvidia || true
  modprobe nvidia-uvm || true
  until_ok 60 driver_works || die "the driver is installed but nvidia-smi does not work: a reboot may be needed, the kit never reboots"
}

node_fetch() {
  local pids=() name sha
  fetch "$K3S_BASE/k3s" "$K3S_SHA" "$DL/k3s" & pids+=($!)
  fetch "$K3S_BASE/k3s-airgap-images-amd64.tar" "$K3S_AIRGAP_SHA" "$DL/k3s-airgap-images-amd64.tar" & pids+=($!)
  fetch "$K3S_INSTALL_URL" "$K3S_INSTALL_SHA" "$DL/k3s-install.sh" & pids+=($!)
  while read -r name sha; do
    fetch "$NCT_BASE/${name}_${NCT_VERSION}_amd64.deb" "$sha" "$DL/${name}_${NCT_VERSION}_amd64.deb" & pids+=($!)
  done <<<"$NCT_DEBS"
  wait_all "${pids[@]}" || die "a download failed or had the wrong checksum"
}

# The private key is made on the node and never leaves it. Prints the public one.
node_wg_key() {
  local dir="$LAB_HOME/wg"
  install -d -m 0700 "$dir"
  [ -s "$dir/key" ] || (umask 077 && wg genkey >"$dir/key")
  wg pubkey <"$dir/key"
}

node_wg_up() { # ADDR PEERKEY PEERIP
  local addr="$1" peer_key="$2" peer_ip="$3" allowed
  case "$addr" in *.1) allowed="${addr%.1}.2" ;; *) allowed="${addr%.2}.1" ;; esac
  # WG_USERSPACE=1: wireguard-go, where the kernel module must not be loaded.
  if ! ip link show "$WG_IF" >/dev/null 2>&1; then
    if [ "${WG_USERSPACE:-0}" = 1 ]; then wireguard-go "$WG_IF"; else ip link add "$WG_IF" type wireguard; fi
  fi
  ip addr replace "$addr/24" dev "$WG_IF"
  wg set "$WG_IF" listen-port "$WG_PORT" private-key "$LAB_HOME/wg/key" \
    peer "$peer_key" allowed-ips "$allowed/32" endpoint "$peer_ip:$WG_PORT" persistent-keepalive 25
  ip link set "$WG_IF" mtu 1420 up
}

# A full mesh for more than two machines (slurm-cluster.sh).
node_wg_mesh() { # ADDR[,ADDR] "PUBKEY|PEERIP|ALLOWED"...
  local addrs="$1" a spec key ip allowed
  shift
  if ! ip link show "$WG_IF" >/dev/null 2>&1; then
    if [ "${WG_USERSPACE:-0}" = 1 ]; then wireguard-go "$WG_IF"; else ip link add "$WG_IF" type wireguard; fi
  fi
  for a in $(printf '%s' "$addrs" | tr , ' '); do
    case "$a" in 10.231.0.*) ip addr replace "$a/24" dev "$WG_IF" ;; *) ip addr replace "$a/32" dev "$WG_IF" ;; esac
  done
  wg set "$WG_IF" listen-port "$WG_PORT" private-key "$LAB_HOME/wg/key"
  for spec in "$@"; do
    # A public key may hold "/", so split from the right.
    allowed="${spec##*|}"; spec="${spec%|*}"; ip="${spec##*|}"; key="${spec%|*}"
    wg set "$WG_IF" peer "$key" allowed-ips "$allowed" endpoint "$ip:$WG_PORT" persistent-keepalive 25
  done
  ip link set "$WG_IF" mtu 1420 up
  for spec in "$@"; do
    allowed="${spec##*|}"
    for a in $(printf '%s' "$allowed" | tr , ' '); do ip route replace "$a" dev "$WG_IF"; done
  done
}

# Everything that comes in from outside is dropped but SSH, and the tunnel from
# the other node. The hook is before NAT, so a NodePort or a hostPort is closed
# too. It takes itself away after FW_REVERT_S unless firewall-keep says that a
# new SSH connection still worked.
node_firewall() { # PEERIP[,PEERIP]
  local peers="$1" dev ssh_port from=""
  dev="$(public_if "${peers%%,*}")"
  [ -n "$dev" ] || die "no route to ${peers%%,*}"
  [ -z "${SSH_FROM:-}" ] || from="ip saddr { $SSH_FROM, $peers }"
  ssh_port="$(sshd -T 2>/dev/null | awk '$1 == "port" {print $2}' | paste -sd, - || true)"
  nft -f - <<NFT
table inet $FW_TABLE
delete table inet $FW_TABLE
table inet $FW_TABLE {
  chain prerouting {
    type filter hook prerouting priority -150; policy accept;
    iifname != "$dev" accept
    ct state established,related accept
    meta l4proto { icmp, ipv6-icmp } accept
    $from tcp dport { ${ssh_port:-22} } accept
    udp dport { 68, 546 } accept
    ip saddr { $peers } udp dport $WG_PORT accept
    counter drop
  }
  chain output {
    type filter hook output priority 0; policy accept;
    # With the tunnel down these addresses would leave by the public interface.
    ip daddr 10.231.0.0/16 oifname != { "$WG_IF", "lo" } counter drop
  }
}
NFT
  if [ -d /run/systemd/system ]; then
    # A second load within the time limit finds the first timer still there.
    systemctl stop gpw-fw-revert.timer 2>/dev/null || true
    systemctl reset-failed gpw-fw-revert.service gpw-fw-revert.timer 2>/dev/null || true
    systemd-run --quiet --unit=gpw-fw-revert --on-active="$FW_REVERT_S" "$(command -v nft)" delete table inet "$FW_TABLE"
  else
    setsid sh -c "sleep $FW_REVERT_S; nft delete table inet $FW_TABLE" </dev/null >/dev/null 2>&1 &
    echo $! >"$LAB_HOME/fw-revert.pid"
  fi
}
node_firewall_keep() {
  if [ -d /run/systemd/system ]; then
    systemctl stop gpw-fw-revert.timer
  else
    kill -- "-$(cat "$LAB_HOME/fw-revert.pid")"
  fi
  nft list table inet "$FW_TABLE"
}
# The firewall is there, and nothing is left that would take it away.
node_firewall_check() {
  nft list table inet "$FW_TABLE" >/dev/null 2>&1 || die "no lab firewall on this machine"
  ! systemctl is-active -q gpw-fw-revert.timer 2>/dev/null || die "the firewall still removes itself"
  if [ -f "$LAB_HOME/fw-revert.pid" ] && kill -0 -- "-$(cat "$LAB_HOME/fw-revert.pid")" 2>/dev/null; then
    die "the firewall still removes itself"
  fi
  # The agent's /metrics, while it records, is for this machine only.
  ! ss -Hltn 'sport = :9402' | awk '{print $4}' | grep -v '^127\.0\.0\.1:' >/dev/null || die "port 9402 listens beyond loopback"
}
node_firewall_off() { nft delete table inet "$FW_TABLE"; }

# The config both kinds of node share. k3s reads it on its own.
node_k3s_config() { # NODEIP NAME
  install -d -m 0700 /etc/rancher/k3s
  (umask 077 && printf 'node-ip: %s\nnode-name: %s\nflannel-iface: %s\n' "$1" "$2" "$WG_IF" >/etc/rancher/k3s/config.yaml)
  [ "${GPU_CDI:-1}" = 1 ] || echo 'default-runtime: nvidia' >>/etc/rancher/k3s/config.yaml
}

node_k3s_agent() { # SERVER NODEIP NAME
  local token
  read -r token
  mkdir -p /var/lib/rancher/k3s/agent/images
  install -m 0755 "$DL/k3s" /usr/local/bin/k3s
  cp "$DL/k3s-airgap-images-amd64.tar" /var/lib/rancher/k3s/agent/images/
  node_k3s_config "$2" "$3"
  printf 'server: https://%s:6443\ntoken: %s\n' "$1" "$token" >>/etc/rancher/k3s/config.yaml
  : >"$LAB_HOME/k3s-installed"
  INSTALL_K3S_SKIP_DOWNLOAD=true INSTALL_K3S_EXEC=agent run sh "$DL/k3s-install.sh"
}

node_pull() {
  local img
  for img in "$IMAGE_CUDA_PINNED" "$IMAGE_BUSYBOX"; do run k3s crictl pull "$img" >/dev/null; done
}

mkdir -p "$LAB_HOME" "$STEP_DIR"
cmd="${1:-}"
[ -n "$cmd" ] || die "which part? see the head of this file"
shift
case "$cmd" in
  info) node_info ;;
  prereqs) node_prereqs ;;
  driver) node_driver ;;
  fetch) node_fetch ;;
  toolkit) (step_toolkit) ;;
  wg-key) node_wg_key ;;
  wg-up) node_wg_up "$@" ;;
  wg-mesh) node_wg_mesh "$@" ;;
  firewall) node_firewall "$@" ;;
  firewall-keep) node_firewall_keep ;;
  firewall-check) node_firewall_check ;;
  firewall-off) node_firewall_off ;;
  k3s-config) node_k3s_config "$@" ;;
  k3s-agent) node_k3s_agent "$@" ;;
  pull) node_pull ;;
  import) run k3s ctr -n k8s.io images import "$1" ;;
  *) die "unknown part: $cmd" ;;
esac
