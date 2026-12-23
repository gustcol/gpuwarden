# shellcheck shell=bash
# The NVIDIA driver, for sessions 2 and 3. Source after lib.sh and common.sh.

gpu_on_pci() {
  local d
  for d in "${SYS_PCI:-/sys/bus/pci/devices}"/*; do
    [ "$(cat "$d/vendor" 2>/dev/null)" = 0x10de ] || continue
    case "$(cat "$d/class" 2>/dev/null)" in 0x03*) return 0 ;; esac
  done
  return 1
}

# --- session 3: keeping a confidential GPU open ---
# In CC mode the driver drops the session keys when the last client closes the
# GPU, and then only a GPU reset brings it back. Until nvidia-persistenced holds
# it in UVM persistence mode, a background process holds the device open. It
# lives across steps.
NVIDIA_DEV="${NVIDIA_DEV:-/dev/nvidia0}"
HOLD_FILE="${GPU_HOLD_FILE:-/run/gpuwarden-lab/gpu-hold.pid}"

uvm_persistence_on() { pgrep -a nvidia-persiste 2>/dev/null | grep -- '--uvm-persistence-mode' >/dev/null; }
holder_pid() {
  local p
  p="$(cat "$HOLD_FILE" 2>/dev/null || true)"
  [ -n "$p" ] && [ "$(cat "/proc/$p/comm" 2>/dev/null)" = sleep ] && printf '%s' "$p"
}
gpu_hold() {
  [ "${LAB_CC:-0}" = 1 ] || return 0
  if uvm_persistence_on || [ -n "$(holder_pid || true)" ]; then return 0; fi
  # Make the device file without starting a client that would close again.
  if [ ! -e "$NVIDIA_DEV" ] && [ -e /proc/driver/nvidia/version ] && have nvidia-modprobe; then nvidia-modprobe -c 0 || true; fi
  [ -e "$NVIDIA_DEV" ] || return 0
  mkdir -p "$(dirname "$HOLD_FILE")"
  # A session of its own, so that a step's time limit does not take it along.
  setsid bash -c 'exec 3<>"$1" || exit 1; echo "$$" >"$2"; exec sleep 21600' _ "$NVIDIA_DEV" "$HOLD_FILE" </dev/null >/dev/null 2>&1 &
  sleep 1
  if [ -n "$(holder_pid || true)" ]; then log "holding $NVIDIA_DEV open (pid $(holder_pid))"
  else note "could not hold $NVIDIA_DEV open: the GPU may need a reset (NVIDIA's CC deployment guide)"; fi
}
gpu_release() {
  local p
  p="$(holder_pid || true)"
  [ -z "$p" ] || kill "$p" 2>/dev/null || true
  rm -f "$HOLD_FILE"
}
# At the end of a run. Letting go before persistence runs would cost the GPU its
# session, so then the holder stays.
gpu_release_at_end() {
  [ "${LAB_CC:-0}" = 1 ] || return 0
  if uvm_persistence_on; then gpu_release
  elif [ -n "$(holder_pid || true)" ]; then
    log "UVM persistence mode is not running, so pid $(holder_pid) keeps $NVIDIA_DEV open. Run --only persistence; killing it may cost a GPU reset"
  fi
}

driver_works() { "$NVIDIA_SMI" -L 2>/dev/null | grep '^GPU ' >/dev/null; }
gpu_query() { "$NVIDIA_SMI" --query-gpu="$1" --format=csv,noheader,nounits | head -n 1; }
gpu_count() { "$NVIDIA_SMI" -L | grep -c '^GPU '; }

pf_gpu() {
  if driver_works; then
    note "GPU: $(gpu_query name), $(gpu_query memory.total) MiB, driver $(gpu_query driver_version) already installed"
  elif gpu_on_pci; then
    note "GPU on the PCI bus, no working driver: the driver step will install one"
    if have mokutil && mokutil --sb-state 2>/dev/null | grep 'SecureBoot enabled' >/dev/null; then
      pf_bad "Secure Boot is on and there is no driver: an unsigned module will not load"
    fi
    apt-cache show "linux-headers-$(uname -r)" >/dev/null 2>&1 || [ -d "/lib/modules/$(uname -r)/build" ] \
      || note "no package list for linux-headers-$(uname -r) yet; the driver step needs it"
  elif [ "${LAB_ALLOW_NO_GPU:-0}" = 1 ]; then
    note "no NVIDIA GPU, continuing because LAB_ALLOW_NO_GPU=1: GPU steps cannot pass"
  else
    pf_bad "no NVIDIA GPU on the PCI bus"
  fi
}

# Confidential mode needs the kernel crypto algorithms loaded before the driver.
lkca_conf() {
  printf 'install nvidia /sbin/modprobe ecdsa_generic; /sbin/modprobe ecdh; /sbin/modprobe --ignore-install nvidia\n' \
    >"${MODPROBE_DIR:-/etc/modprobe.d}/nvidia-lkca.conf"
}

# install_driver: from NVIDIA's CUDA repository, one exact version. Never reboots.
install_driver() {
  local tag sha
  tag="$(ubuntu_tag)"
  case "$tag" in 2204) sha="$CUDA_KEYRING_SHA_2204" ;; 2404) sha="$CUDA_KEYRING_SHA_2404" ;; *) fail "no pin for Ubuntu $tag" ;; esac
  fetch "https://developer.download.nvidia.com/compute/cuda/repos/ubuntu$tag/x86_64/cuda-keyring_1.1-1_all.deb" "$sha" "$DL/cuda-keyring-$tag.deb"
  run dpkg -i "$DL/cuda-keyring-$tag.deb"
  apt_install "linux-headers-$(uname -r)"
  run apt-get install "${APT_OPTS[@]}" "nvidia-driver-pinning-$NV_DRIVER_VERSION"
  run apt-get install -y -q -o DPkg::Lock::Timeout=300 "nvidia-open=$NV_DRIVER_VERSION"
}

step_driver() {
  if driver_works; then pass "driver $(gpu_query driver_version) was already there, left as it is"; fi
  gpu_on_pci || cant "no NVIDIA GPU on the PCI bus"
  [ "${LAB_CC:-0}" != 1 ] || lkca_conf
  install_driver
  # nouveau holds the GPU on a plain image. Unloading it can work without a reboot.
  if grep -q '^nouveau ' /proc/modules; then modprobe -r nouveau || note "nouveau could not be unloaded"; fi
  modprobe nvidia || true
  modprobe nvidia-uvm || true
  gpu_hold
  until_ok 60 driver_works \
    || cant "the driver is installed but nvidia-smi does not work. A reboot may be needed: the kit never reboots, do it only if your provider supports it, then run the script again"
  pass "installed driver $(gpu_query driver_version)"
}
