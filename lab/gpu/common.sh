# shellcheck shell=bash
# Steps and helpers that more than one session uses. Source after lib.sh.

APT_OPTS=(-y -q -o DPkg::Lock::Timeout=300 --no-install-recommends)

# Cloud images often run apt on first boot; wait for it, then install.
apt_install() {
  if have cloud-init; then timeout 300 cloud-init status --wait >/dev/null 2>&1 || true; fi
  export DEBIAN_FRONTEND=noninteractive
  run apt-get update -q -o DPkg::Lock::Timeout=300
  run apt-get install "${APT_OPTS[@]}" "$@"
}

# --- preflight pieces (all of them together stay well under two minutes) ---
PF_BAD=0
pf_bad() { note "NOT USABLE: $*"; PF_BAD=1; }

pf_base() { # MIN_FREE_GIB
  local free want="$1" tool
  if [ "$(id -u)" != 0 ] && [ "${LAB_ALLOW_NONROOT:-0}" != 1 ]; then pf_bad "run as root (sudo)"; fi
  [ "$(uname -m)" = x86_64 ] || pf_bad "needs x86_64, this is $(uname -m)"
  [ "$(os_release ID)" = ubuntu ] || pf_bad "needs Ubuntu, this is $(os_release ID)"
  case "$(os_release VERSION_ID)" in
    22.04|24.04) ;;
    *) pf_bad "needs Ubuntu 22.04 or 24.04, this is $(os_release VERSION_ID)" ;;
  esac
  for tool in curl sha256sum timeout python3 tar apt-get; do
    have "$tool" || pf_bad "missing tool: $tool"
  done
  mkdir -p "$LAB_HOME"
  free=$(($(df -Pk "$LAB_HOME" | awk 'NR==2 {print $4}') / 1024 / 1024))
  [ "$free" -ge "$want" ] || pf_bad "needs ${want} GiB free for $LAB_HOME, has ${free}"
  note "Ubuntu $(os_release VERSION_ID), kernel $(uname -r), $(nproc) vCPU, ${free} GiB free"
}

# pf_reach URL...: every host must answer, and the clock must agree with them
# (attestation certificates and nonce ages depend on it).
pf_reach() {
  local url pids=() tmp i=0 skew date_hdr
  tmp="$(mktemp -d)"
  for url in "$@"; do
    i=$((i + 1))
    { curl --silent --show-error --head --connect-timeout 10 --max-time 20 --output "$tmp/$i" --dump-header "$tmp/$i.h" "$url" || echo "$url" >"$tmp/$i.bad"; } &
    pids+=($!)
  done
  wait "${pids[@]}"
  if compgen -G "$tmp/*.bad" >/dev/null; then pf_bad "no answer from: $(cat "$tmp"/*.bad | tr '\n' ' ')"; fi
  date_hdr="$(sed -n 's/^[Dd]ate: //p' "$tmp"/*.h 2>/dev/null | head -n 1 | tr -d '\r')"
  if [ -n "$date_hdr" ]; then
    skew=$(($(date +%s) - $(date -d "$date_hdr" +%s)))
    [ "${skew#-}" -le 120 ] || pf_bad "the clock is off by ${skew}s; fix time sync first"
  fi
  rm -rf "$tmp"
}

pf_done() {
  [ "$PF_BAD" = 0 ] || fail "this VM cannot run the session"
  pass
}

pf_sev_guest() {
  [ -e "$SEV_GUEST_DEV" ] || modprobe sev-guest 2>/dev/null || true
  [ -e "$SEV_GUEST_DEV" ] || pf_bad "no $SEV_GUEST_DEV: this is not an SEV-SNP guest (or the kernel has no sev-guest driver)"
}

# --- build ---
install_go() {
  [ -x "$LAB_HOME/go/bin/go" ] && "$LAB_HOME/go/bin/go" version | grep "go$GO_VERSION " >/dev/null && return 0
  fetch "$GO_URL" "$GO_SHA" "$DL/go$GO_VERSION.tar.gz"
  # Moved, not deleted: LAB_HOME is the operator's choice.
  set_aside "$LAB_HOME/go"
  tar -C "$LAB_HOME" -xzf "$DL/go$GO_VERSION.tar.gz"
}

# GPUWARDEN_BIN=<file> uses a binary built elsewhere. Otherwise build it here.
step_build() {
  mkdir -p "$BIN"
  if [ -n "${GPUWARDEN_BIN:-}" ]; then
    run install -m 0755 "$GPUWARDEN_BIN" "$GPUWARDEN"
    note "using the binary given in GPUWARDEN_BIN"
  else
    install_go
    (cd "$REPO_ROOT" && run env CGO_ENABLED=0 GOTOOLCHAIN=local GOCACHE="$LAB_HOME/gocache" GOPATH="$LAB_HOME/gopath" \
      "$LAB_HOME/go/bin/go" build -trimpath -buildvcs=false -ldflags "-X main.version=lab+$(repo_commit)" -o "$GPUWARDEN" ./cmd/gpuwarden)
  fi
  run "$GPUWARDEN" version
  pass "$("$GPUWARDEN" version 2>&1 | head -n 1)"
}

# --- versions ---
# version_of CMD ARGS...: the first line it prints, or "not there".
version_of() {
  command -v "$1" >/dev/null 2>&1 || { echo "not there"; return 0; }
  "$@" 2>&1 | grep -v '^[[:space:]]*$' | head -n 1 || echo "gave no version"
}
step_versions() {
  local f="$RESULTS/versions.txt"
  {
    echo "date_utc: $(date -u +%FT%TZ)"
    echo "commit: $(repo_commit)"
    echo "os: $(os_release PRETTY_NAME)"
    echo "kernel: $(uname -r)"
    echo "vcpu: $(nproc)"
    free -g | sed -n 's/^Mem: *\([0-9]*\).*/memory_gib: \1/p'
    echo "gpuwarden: $(version_of "$GPUWARDEN" version)"
    echo "snpguest: $(version_of "$SNPGUEST" --version)"
    echo "nvattest: $(version_of "$NVATTEST" version)"
    echo "gpu: $(version_of "$NVIDIA_SMI" --query-gpu=name,driver_version,vbios_version --format=csv,noheader)"
    echo "k3s: $(version_of k3s --version)"
    echo "helm: $(version_of "$BIN/helm" version --short)"
    echo "slurm: $(version_of /opt/slurm/bin/sinfo --version)"
    echo "nvidia-ctk: $(version_of nvidia-ctk --version)"
    true
  } >"$f"
  cat "$f"
  pass "versions.txt written"
}

# --- shared copy ---
step_sanitize() {
  local out="$RESULTS-share" bad
  claim_folder "$out"
  rm -rf "$out"
  install -d -m 0700 "$out"
  : >"$out/$MARKER"
  rc_of python3 -I "$KIT_DIR/sanitize.py" "$RESULTS" "$out" --nvidia-smi "$NVIDIA_SMI"
  bad=$RC
  [ "$bad" = 0 ] || { rm -rf "$out"; fail "the shared copy still held an identifier and was removed"; }
  pass "shareable copy in $out (read it before you send it)"
}
