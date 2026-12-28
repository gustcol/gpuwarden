#!/usr/bin/env bash
# shellcheck disable=SC2329,SC2034  # steps are called by name; lib.sh reads the variables
# A real Slurm cluster on four machines, for rules, SSH sessions and recordings.
# Runs as root on the controller. slurm-drive.sh copies the kit, writes
# $LAB_HOME/cluster.env and starts the steps: see docs/GPU-LAB.md#slurm-cluster.
set -euo pipefail
SESSION=slurm-cluster
SESSION_TITLE="Slurm cluster: rules, SSH sessions and recordings"
SESSION_SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
# shellcheck source=lib.sh
. "$(dirname "$SESSION_SCRIPT")/lib.sh"
# shellcheck source=common.sh
. "$KIT_DIR/common.sh"
# shellcheck source=slurm.sh
. "$KIT_DIR/slurm.sh"
# step_build builds on this machine only; the steps here copy it to the others.
eval "$(declare -f step_build | sed '1s/^step_build/step_build_here/')"
# shellcheck source=slurm-conf.sh
. "$KIT_DIR/slurm-conf.sh"
# shellcheck source=slurm-record.sh
. "$KIT_DIR/slurm-record.sh"
# shellcheck source=slurm-extra.sh
. "$KIT_DIR/slurm-extra.sh"

# CTL_PUB, LOGIN_PUB, GPU1_PUB, GPU2_PUB, ADMIN_CIDRS, FAKE_GPU, CASE_SCALE, LAB_NO_TMPFS
if [ -f "$LAB_HOME/cluster.env" ]; then
  # shellcheck source=/dev/null
  . "$LAB_HOME/cluster.env"
fi
FAKE_GPU="${FAKE_GPU:-0}"
PEER_KIT="${PEER_KIT:-/opt/gpuwarden-kit}"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=accept-new -o ControlPath=none -o ServerAliveInterval=30)
slurm_path
export TZ=UTC

NODES="ctl login gpu1 gpu2"
addr_of() { case "$1" in ctl) echo 1 ;; login) echo 2 ;; gpu1) echo 3 ;; gpu2) echo 4 ;; esac; }
pub_of() {
  case "$1" in ctl) echo "${CTL_PUB:-}" ;; login) echo "${LOGIN_PUB:-}" ;; gpu1) echo "${GPU1_PUB:-}" ;; gpu2) echo "${GPU2_PUB:-}" ;; esac
}
# on NODE CMD...: run it there. The controller is this machine.
# shellcheck disable=SC2029  # the command is built here on purpose
on() {
  local n="$1"
  shift
  if [ "$n" = ctl ]; then "$@"; else ssh "${SSH_OPTS[@]}" "root@$(pub_of "$n")" "$(printf '%q ' "$@")"; fi
}
# node NODE SCRIPT PART...: node.sh or slurm-node.sh there.
node() {
  local n="$1" script="$2"
  shift 2
  on "$n" env LAB_HOME="$LAB_HOME" FAKE_GPU="$FAKE_GPU" SSH_FROM="${SSH_FROM:-}" WG_USERSPACE="${WG_USERSPACE:-0}" \
    bash "$PEER_KIT/lab/gpu/$script" "$@"
}
# all PART...: slurm-node.sh on every machine, side by side.
all() {
  local n pids=() bad=0 i=0 names=()
  for n in $NODES; do
    node "$n" slurm-node.sh "$@" >"$STEP_DIR/$1-$n.log" 2>&1 </dev/null &
    pids+=($!) names+=("$n")
  done
  for i in "${!pids[@]}"; do
    wait "${pids[$i]}" || { bad=1; note "$1 failed on ${names[$i]}: $(tail -n 3 "$STEP_DIR/$1-${names[$i]}.log" | tr '\n' ' ')"; }
  done
  return "$bad"
}

# How far each clock is from the controller's, for reading the records together.
clocks() { # WHEN
  local n a t b
  for n in login gpu1 gpu2; do
    a="$(date +%s.%N)"
    t="$(on "$n" date +%s.%N)" || continue
    b="$(date +%s.%N)"
    awk -v w="$1" -v n="$n" -v at="$(date -u +%FT%TZ)" -v a="$a" -v t="$t" -v b="$b" \
      'BEGIN {printf "%s\t%s\t%s\toffset_s=%.3f\tround_trip_s=%.3f\n", w, n, at, t - (a + b) / 2, b - a}'
  done >>"$RESULTS/clocks.tsv"
  # And what each machine says about its own clock.
  for n in $NODES; do
    printf '# %s\n' "$1"
    node "$n" slurm-node.sh clock </dev/null || echo "$n could not be asked"
  done >>"$RESULTS/clock-sync.txt" 2>&1
}
# What names each machine, for sanitize. Added to, never emptied: the first
# look sees the host names from before the machines are renamed.
words() {
  local n bad=0
  touch "$LAB_HOME/private-words"
  chmod 600 "$LAB_HOME/private-words"
  for n in $NODES; do
    node "$n" slurm-node.sh words >>"$LAB_HOME/private-words" || bad=1
    printf '%s\t<ip-%s>\n' "$(pub_of "$n")" "$n" >>"$LAB_HOME/private-words"
  done
  sort -u -o "$LAB_HOME/private-words" "$LAB_HOME/private-words"
  return "$bad"
}
mig_on() { on "$1" sh -c 'command -v nvidia-smi >/dev/null && nvidia-smi --query-gpu=mig.mode.current --format=csv,noheader' 2>/dev/null | grep -ix enabled >/dev/null; }

step_preflight() {
  local n info
  for n in $NODES; do [ -n "$(pub_of "$n")" ] || fail "no address for $n in $LAB_HOME/cluster.env"; done
  pf_base 20
  for n in $NODES; do
    info="$(on "$n" sh -c '. /etc/os-release; echo "$VERSION_ID $(id -u) $(uname -m) $(nproc) $(free -g | awk "/^Mem:/ {print \$2}") $(df -Pk / | awk "NR==2 {print int(\$4/1048576)}")"')" \
      || fail "cannot run a command on $n: is root's key of this machine there?"
    read -r ver uid arch cpus mem disk <<<"$info"
    note "$n: Ubuntu $ver, $arch, $cpus vCPU, ${mem} GiB memory, ${disk} GiB free"
    [ "$ver" = 24.04 ] && [ "$uid" = 0 ] && [ "$arch" = x86_64 ] || pf_bad "$n needs Ubuntu 24.04 x86_64 and root"
    case "$n" in gpu*) [ "$disk" -ge 30 ] || pf_bad "$n needs 30 GiB free" ;; *) [ "$disk" -ge 10 ] || pf_bad "$n needs 10 GiB free" ;; esac
    case "$n" in
      gpu*)
        if [ "$FAKE_GPU" = 1 ]; then note "$n: FAKE_GPU=1, no GPU is looked for"
        else
          on "$n" sh -c 'nvidia-smi -L || lspci -d 10de: | grep .' >"$STEP_DIR/$n-gpu.txt" 2>&1 || pf_bad "$n shows no NVIDIA GPU"
          ! mig_on "$n" || pf_bad "$n has MIG on: turn it off"
        fi ;;
    esac
  done
  words || fail "slurm-node.sh does not run on every machine: is the kit there?"
  clocks preflight
  [ "${LAB_PREFLIGHT_NO_REACH:-0}" = 1 ] || pf_reach https://download.schedmd.com https://go.dev https://download.pytorch.org https://nvcr.io/v2/
  pf_done
}

step_prereqs() {
  local n pids=() bad=0
  for n in $NODES; do
    case "$n" in gpu*) role=gpu ;; *) role="$n" ;; esac
    node "$n" slurm-node.sh prep "$role" "gpw-$n" >"$STEP_DIR/prep-$n.log" 2>&1 </dev/null & pids+=($!)
  done
  wait_all "${pids[@]}" || bad=1
  [ "$bad" = 0 ] || { tail -n 5 "$STEP_DIR"/prep-*.log; fail "packages did not install on every machine"; }
  pass "packages, names and the tenant users on four machines"
}

step_driver() {
  local n pids=() i=0
  [ "$FAKE_GPU" != 1 ] || pass "FAKE_GPU=1: stubbed, no driver"
  for n in gpu1 gpu2; do node "$n" node.sh driver >"$STEP_DIR/driver-$n.log" 2>&1 </dev/null & pids+=($!); done
  for n in gpu1 gpu2; do
    wait "${pids[$i]}" || { tail -n 10 "$STEP_DIR/driver-$n.log"; cant "no working driver on $n; the kit never reboots"; }
    ! mig_on "$n" || cant "$n has MIG on: turn it off"
    note "$n: $(tail -n 1 "$STEP_DIR/driver-$n.log")"
    i=$((i + 1))
  done
  pass "a driver on both GPU nodes"
}

# A binary built elsewhere is only run when it is the one that was reviewed.
given_bin() { # FILE SHA256 NAME_OF_THE_SHA_SETTING
  [ -n "$2" ] || fail "set $3 in the hosts file to the SHA-256 of the binary you mean to record with"
  [ "$(sha256sum "$1" | cut -d' ' -f1)" = "$2" ] || fail "$1 is not the binary of $3: got $(sha256sum "$1" | cut -d' ' -f1)"
}
step_build() {
  local n node_bin="$BIN/gpuwarden-node"
  rm -f "$node_bin" "$LAB_HOME/agent.sha256"
  [ -z "${GPUWARDEN_BIN:-}" ] || given_bin "$GPUWARDEN_BIN" "${GPUWARDEN_SHA256:-}" GPUWARDEN_SHA256
  [ -z "${GPUWARDEN_NODE_BIN:-}" ] || given_bin "$GPUWARDEN_NODE_BIN" "${GPUWARDEN_NODE_SHA256:-}" GPUWARDEN_NODE_SHA256
  (step_build_here) || fail "gpuwarden did not build"
  if [ -n "${GPUWARDEN_BIN:-}" ]; then
    "$GPUWARDEN" agent --help 2>&1 | grep -- '-slurm-node' >/dev/null ||
      fail "the binary of GPUWARDEN_BIN has no agent --slurm-node: it cannot record GPU use of Slurm jobs"
    grep -a -q unreadableJobsOmitted "$GPUWARDEN" ||
      fail "the binary of GPUWARDEN_BIN is older than the per-job state of the agent (unreadableJobsOmitted): it would record a run that cannot be judged"
    printf '%s\n' "$GPUWARDEN_SHA256" >"$LAB_HOME/agent.sha256"
  fi
  if [ -n "${GPUWARDEN_NODE_BIN:-}" ]; then
    run install -m 0755 "$GPUWARDEN_NODE_BIN" "$node_bin"
    "$node_bin" collect-node --help >/dev/null 2>&1 || fail "the binary of GPUWARDEN_NODE_BIN has no collect-node"
  fi
  rm -f "$STEP_DIR/passed"
  for n in login gpu1 gpu2; do
    on "$n" sh -c "mkdir -p $BIN && cat >$GPUWARDEN.part && chmod 755 $GPUWARDEN.part && mv $GPUWARDEN.part $GPUWARDEN && $GPUWARDEN version" <"$GPUWARDEN" \
      || fail "the binary does not run on $n"
    on "$n" rm -f "$node_bin" "$LAB_HOME/agent.sha256" || fail "could not clean up on $n"
    if [ -x "$node_bin" ]; then
      on "$n" sh -c "cat >$node_bin.part && chmod 755 $node_bin.part && mv $node_bin.part $node_bin" <"$node_bin" || fail "could not copy gpuwarden-node to $n"
    fi
    if [ -s "$LAB_HOME/agent.sha256" ]; then
      on "$n" sh -c "cat >$LAB_HOME/agent.sha256" <"$LAB_HOME/agent.sha256" || fail "could not copy the checksum to $n"
    fi
  done
  {
    printf 'gpuwarden\t%s\t%s\n' "$("$GPUWARDEN" version 2>&1 | head -n 1)" "$(sha256sum "$GPUWARDEN" | cut -d' ' -f1)"
    [ ! -x "$node_bin" ] || printf 'gpuwarden-node\t%s\t%s\n' "$("$node_bin" version 2>&1 | head -n 1)" "$(sha256sum "$node_bin" | cut -d' ' -f1)"
  } >"$RESULTS/binaries.tsv"
  pass "gpuwarden on four machines: $("$GPUWARDEN" version 2>&1 | head -n 1)"
}

# The tunnel between all four, then the firewall, which takes itself away again
# unless network-keep says that new SSH connections still work.
step_network() {
  local n m key specs allowed others
  [ -n "${ADMIN_CIDRS:-}" ] || fail "ADMIN_CIDRS is empty: it names who may SSH in"
  # A new firewall is not kept yet, whatever an earlier network-keep said.
  rm -f "$(step_dir network-keep)/status"
  for n in $NODES; do
    key="$(node "$n" node.sh wg-key)" || fail "no WireGuard key on $n"
    printf '%s\n' "$key" >"$STEP_DIR/key-$n"
  done
  for n in $NODES; do
    specs=()
    for m in $NODES; do
      [ "$m" != "$n" ] || continue
      allowed="10.231.0.$(addr_of "$m")/32"
      [ "$m" != login ] || allowed="$allowed,10.231.1.1/32,10.231.1.2/32"
      specs+=("$(cat "$STEP_DIR/key-$m")|$(pub_of "$m")|$allowed")
    done
    allowed="10.231.0.$(addr_of "$n")"
    [ "$n" != login ] || allowed="$allowed,10.231.1.1,10.231.1.2"
    node "$n" node.sh wg-mesh "$allowed" "${specs[@]}" || fail "the tunnel did not come up on $n"
  done
  until_ok 30 ping -c 1 -W 2 10.231.0.3 || fail "no ping through the tunnel (is UDP ${WG_PORT:-51820} open between the machines?)"
  for n in login gpu1 gpu2 ctl; do
    others=""
    for m in $NODES; do [ "$m" = "$n" ] || others="${others:+$others,}$(pub_of "$m")"; done
    SSH_FROM="$ADMIN_CIDRS" node "$n" node.sh firewall "$others" || fail "the firewall did not load on $n; rules go away on their own in ${FW_REVERT_S:-180}s"
    [ "$n" = ctl ] || on "$n" true || fail "SSH to $n stopped working; its rules go away on their own"
  done
  for n in $NODES; do
    until_ok 20 ping -c 1 -W 2 "10.231.0.$(addr_of "$n")" || fail "the firewall broke the tunnel to $n"
  done
  pass "tunnel and firewall up; run network-keep within ${FW_REVERT_S:-180}s, after new SSH logins to all four work"
}
step_network_keep() {
  local n
  for n in $NODES; do
    node "$n" node.sh firewall-keep >"$STEP_DIR/nft-$n.txt" || fail "no rules to keep on $n: run network again"
  done
  pass "only SSH from $(printf '%s' "${ADMIN_CIDRS:-}" | tr , '\n' | grep -c .) admin address(es) and the four machines comes in"
}

step_slurm_build() {
  local src="$LAB_HOME/slurm-src"
  if [ ! -x "$SLURM_PREFIX/sbin/slurmd" ] || ! "$SLURM_PREFIX/sbin/slurmd" -V | grep "$SLURM_VERSION" >/dev/null || [ ! -f "$LAB_HOME/slurm-dist.tgz" ]; then
    fetch "$SLURM_URL" "$SLURM_SHA" "$DL/slurm-$SLURM_VERSION.tar.bz2" || fail "no Slurm source"
    set_aside "$src"; mkdir -p "$src"
    run tar -C "$src" --strip-components=1 -xjf "$DL/slurm-$SLURM_VERSION.tar.bz2"
    (
      cd "$src"
      ./configure --prefix="$SLURM_PREFIX" --sysconfdir=/etc/slurm --with-pam_dir=/usr/lib/x86_64-linux-gnu/security >"$STEP_DIR/configure.log" 2>&1
      make -j"$(nproc)" >"$STEP_DIR/make.log" 2>&1
      make install >"$STEP_DIR/install.log" 2>&1
      make -C contribs/pam_slurm_adopt >"$STEP_DIR/pam.log" 2>&1
      make -C contribs/pam_slurm_adopt install >>"$STEP_DIR/pam.log" 2>&1
      mkdir -p "$SLURM_PREFIX/units"
      cp etc/slurmctld.service etc/slurmd.service etc/slurmdbd.service "$SLURM_PREFIX/units/"
    ) || { tail -n 30 "$STEP_DIR"/*.log; fail "Slurm did not build"; }
    [ -f "$SLURM_PREFIX/lib/slurm/cgroup_v2.so" ] || fail "built without the cgroup v2 plugin"
    [ -f "$SLURM_PREFIX/lib/slurm/accounting_storage_mysql.so" ] || fail "built without the accounting database plugin"
    run tar -C / -czf "$LAB_HOME/slurm-dist.tgz" "${SLURM_PREFIX#/}" usr/lib/x86_64-linux-gnu/security/pam_slurm_adopt.so
  fi
  pass "Slurm $SLURM_VERSION built, with pam_slurm_adopt"
}

unit_as_root() { # NODE UNIT...
  local n="$1" u
  shift
  for u in "$@"; do
    on "$n" sh -c "cp $SLURM_PREFIX/units/$u.service /etc/systemd/system/ && mkdir -p /etc/systemd/system/$u.service.d && printf '[Service]\nUser=root\nGroup=root\n' >/etc/systemd/system/$u.service.d/lab.conf && systemctl daemon-reload && systemctl enable $u" || return 1
  done
}
dbd_up() { sacctmgr -n list cluster >/dev/null 2>&1; }
closed() { ! timeout 6 bash -c "</dev/tcp/$1/$2" 2>/dev/null; }

step_slurm_deploy() {
  local m
  # Looked at now: a saved PASS does not say that the rules are still there.
  for m in $NODES; do
    node "$m" node.sh firewall-check || fail "the firewall is not up and kept on $m: run network and network-keep again"
  done
  local n pw
  for n in $NODES; do
    node "$n" slurm-node.sh slurm-install <"$LAB_HOME/slurm-dist.tgz" || fail "Slurm does not run on $n"
  done
  [ -s /etc/munge/munge.key ] || fail "no munge key on the controller"
  for n in login gpu1 gpu2; do
    on "$n" sh -c 'umask 077 && cat >/etc/munge/munge.key && chown munge:munge /etc/munge/munge.key' </etc/munge/munge.key || fail "no munge key on $n"
  done
  for n in $NODES; do on "$n" systemctl restart munge || fail "munge did not start on $n"; done
  for n in gpu1 gpu2; do
    node "$n" slurm-node.sh gpu-device >/dev/null || fail "no GPU device file on $n"
  done
  # The controller is a CPU-only compute node too, for the long CPU stand-in.
  for n in gpu1 gpu2 ctl; do
    on "$n" "$SLURM_PREFIX/sbin/slurmd" -C >"$LAB_HOME/hw-$n" || fail "slurmd -C did not run on $n"
  done

  run systemctl enable --now mariadb
  [ -s "$LAB_HOME/dbpass" ] || (umask 077 && head -c 24 /dev/urandom | base64 | tr -d '/+=' >"$LAB_HOME/dbpass")
  pw="$(cat "$LAB_HOME/dbpass")"
  mysql <<SQL || fail "could not make the accounting database user"
CREATE USER IF NOT EXISTS 'slurm'@'localhost' IDENTIFIED BY '$pw';
GRANT ALL ON slurm_acct_db.* TO 'slurm'@'localhost';
SQL
  mkdir -p /etc/slurm /var/log/slurm
  # A new file: writing into an old one keeps its mode, and slurmdbd insists on 600.
  # The old one is moved, not deleted: it may not be this kit's.
  set_aside /etc/slurm/slurmdbd.conf
  (umask 077 && cat >/etc/slurm/slurmdbd.conf <<CONF
AuthType=auth/munge
DbdHost=gpw-ctl
SlurmUser=root
StorageType=accounting_storage/mysql
StorageUser=slurm
StoragePass=$pw
StorageLoc=slurm_acct_db
LogFile=/var/log/slurm/slurmdbd.log
CONF
  )
  unit_as_root ctl slurmdbd slurmctld slurmd || fail "no units on the controller"
  unit_as_root gpu1 slurmd || fail "no unit on gpu1"
  unit_as_root gpu2 slurmd || fail "no unit on gpu2"
  # slurmdbd needs the names of the cluster before slurm.conf is in place.
  write_conf good "$LAB_HOME/conf-good"
  install -m 0644 "$LAB_HOME/conf-good/slurm.conf" /etc/slurm/slurm.conf
  run systemctl restart slurmdbd
  until_ok 90 dbd_up || { tail -n 30 /var/log/slurm/slurmdbd.log; fail "slurmdbd does not answer"; }
  sacctmgr -i add cluster gpulab >/dev/null 2>&1 || true
  push_conf good
  for n in 6817 6819; do
    on login bash -c "! timeout 6 bash -c '</dev/tcp/$(pub_of ctl)/$n' 2>/dev/null" || fail "port $n of the controller is open on its public address"
  done
  sinfo -N -l
  pass "slurmctld, slurmdbd and three slurmd: two idle GPU nodes and one CPU node; Slurm ports closed on the public address"
}

step_tenants() {
  local t n key id ids=""
  # Jobs a failed run left behind would hold the nodes.
  scancel -u tenant-a 2>/dev/null || true
  scancel -u tenant-b 2>/dev/null || true
  sacctmgr -i add account tenant-a,tenant-b >/dev/null 2>&1 || true
  for t in tenant-a tenant-b; do sacctmgr -i add user "$t" Account="$t" >/dev/null 2>&1 || true; done
  [ "$(sacctmgr -n -P list assoc format=user | grep -c '^tenant-')" -ge 2 ] || fail "the tenants have no association"
  for t in tenant-a tenant-b; do
    key="$(on login runuser -l "$t" -c 'mkdir -p -m 700 ~/.ssh; [ -s ~/.ssh/id_ed25519 ] || ssh-keygen -q -t ed25519 -N "" -f ~/.ssh/id_ed25519; cat ~/.ssh/id_ed25519.pub')" || fail "no key for $t"
    for n in gpu1 gpu2; do
      on "$n" runuser -l "$t" -c "mkdir -p -m 700 ~/.ssh; echo '$key' >~/.ssh/authorized_keys" || fail "could not add the key of $t on $n"
    done
  done
  mkdir -p "$RESULTS/rec"
  for t in "tenant-a gpu1" "tenant-b gpu2"; do
    id="$(submit "${t% *}" "${t#* }" 60 'id; cat /proc/self/cgroup' --gres=gpu:1)" || fail "${t% *} cannot submit from the login node"
    until_ok 90 job_gone "$id" || fail "job $id did not end"
    ids="$ids $id"
  done
  sleep 3
  sacct -X -P -o JobID,User,Account,State,NodeList,AllocTRES -j "$(echo "${ids# }" | tr ' ' ,)" | tee "$STEP_DIR/sacct.txt"
  [ "$(grep -c '|COMPLETED|.*gres/gpu=1' "$STEP_DIR/sacct.txt")" = 2 ] || fail "accounting does not show two completed GPU jobs"
  pass "two tenants submit from the login node, and accounting records their GPU jobs"
}

step_gpu_env() {
  local n pids=() bad=0
  for n in gpu1 gpu2; do
    node "$n" slurm-node.sh gpu-env >"$STEP_DIR/gpu-env-$n.log" 2>&1 </dev/null & pids+=($!)
  done
  wait_all "${pids[@]}" || bad=1
  [ "$bad" = 0 ] || { tail -n 8 "$STEP_DIR"/gpu-env-*.log; fail "PyTorch did not come up"; }
  for n in gpu1 gpu2; do note "$n: $(tail -n 1 "$STEP_DIR/gpu-env-$n.log")"; done
  pass "a GPU load on both GPU nodes; see the notes for dcgm-exporter"
}

# Every rule of the Slurm scan on a wrong and on a right configuration, read
# from the running cluster with lab/slurm/collect.sh.
step_scan_rules() {
  local mode n bad good dir ok=1
  trap 'push_conf good' EXIT
  : >"$RESULTS/rules.txt"
  for mode in bad good; do
    push_conf "$mode"
    dir="$STEP_DIR/$mode"
    mkdir -p "$dir"
    # Exit 3 means some file is not there; the scan then says what it skipped.
    on gpu1 bash -c "export PATH=$SLURM_PREFIX/bin:\$PATH; rm -rf /var/tmp/gpw-collect; $PEER_KIT/lab/slurm/collect.sh /var/tmp/gpw-collect; r=\$?; [ \$r = 0 ] || [ \$r = 3 ]" >"$STEP_DIR/collect-$mode.log" 2>&1 \
      || { cat "$STEP_DIR/collect-$mode.log"; fail "collect.sh failed with the $mode configuration"; }
    on gpu1 tar -C /var/tmp/gpw-collect -c . | tar -x -C "$dir" || fail "could not fetch the collected files"
    "$GPUWARDEN" scan --slurm-dir "$dir" --json "$STEP_DIR/$mode.json" >"$STEP_DIR/$mode.txt" 2>&1 || true
    [ -s "$STEP_DIR/$mode.json" ] || { cat "$STEP_DIR/$mode.txt"; fail "the scan wrote no report"; }
  done
  for n in 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 130; do
    bad="$(python3 -I "$KIT_DIR/rule-check.py" "$STEP_DIR/bad.json" "GPW-$n" any: || echo unreadable)"
    good="$(python3 -I "$KIT_DIR/rule-check.py" "$STEP_DIR/good.json" "GPW-$n" any: || echo unreadable)"
    echo "GPW-$n bad=$bad good=$good" | tee -a "$RESULTS/rules.txt"
    note "GPW-$n bad=$bad good=$good"
    # One version is installed, and the lab sets up no TLS: these two cannot show both sides.
    case "$n" in 113 | 130) continue ;; esac
    # Without namespace/tmpfs the right configuration cannot have it either.
    if [ "$n" = 107 ] && [ "${LAB_NO_TMPFS:-0}" = 1 ]; then continue; fi
    [ "$bad" = found ] || ok=0
    case "$good" in quiet | quiet-with-note*) ;; *) ok=0 ;; esac
  done
  [ "$ok" = 1 ] || fail "not every rule gave bad=found and good=quiet"
  pass "GPW-100 to 112 and 114: reported on the wrong configuration, quiet on the right one"
}

step_agent_start() {
  local n
  # One folder for one recording: a second start keeps the first one whole.
  rm -f "$RESULTS/rec/long-job"
  cancel_leftovers
  set_aside "$RESULTS/rec" "$RESULTS/rec-old"
  mkdir -p "$RESULTS/rec"
  node login slurm-node.sh pool-start 10.231.1.1 3333 || fail "the pool stand-in did not start"
  node login slurm-node.sh pool-start 10.231.1.2 9091 metrics || fail "the metrics listener did not start"
  node login slurm-node.sh pool-start 10.231.1.2 443 quiet || fail "the second listener did not start"
  for n in gpu1 gpu2; do node "$n" slurm-node.sh rec-start || fail "the recorders did not start on $n"; done
  node ctl slurm-node.sh rec-start cpu || fail "the recorders did not start on the controller"
  utc >"$RESULTS/rec/start"
  "$GPUWARDEN" agent --help 2>&1 | grep -- '-slurm-node' >/dev/null || note "MISSING in this binary: agent --slurm-node, so GPU use of Slurm jobs is not in the agent records"
  grep -a -q unreadableJobsOmitted "$GPUWARDEN" || note "MISSING in this binary: the per-job state of unreadable processes"
  [ -x "$BIN/gpuwarden-node" ] || "$GPUWARDEN" collect-node --help >/dev/null 2>&1 || note "MISSING: no binary with collect-node, so only raw cgroup files and ss output are kept"
  clocks agent-start
  for n in gpu1 gpu2 ctl; do node "$n" slurm-node.sh binary || fail "cannot tell which gpuwarden records on $n"; done >"$RESULTS/rec/recorded-by.tsv"
  start_long || fail "the long CPU job was not submitted"
  pass "recording on both GPU nodes and the controller; the long CPU case runs"
}

# The ss polls of a node, and what a gpuwarden with collect-node makes of them.
node_events() { # NODE DIR
  local f t args=()
  mkdir -p "$RESULTS/rec/ss-$1" "$RESULTS/rec/events"
  for f in "$2"/ss/*.txt; do
    [ -s "$f" ] || continue
    cp "$f" "$RESULTS/rec/ss-$1/"
    t="${f##*/}"
    args+=(--ss "${t%.txt}=$f")
  done
  for f in "$2"/cnode/*.jsonl; do [ ! -s "$f" ] || cp "$f" "$RESULTS/rec/events/cpu-$1-${f##*/}"; done
  local bin="$BIN/gpuwarden-node"
  [ -x "$bin" ] || bin="$GPUWARDEN"
  "$bin" collect-node --help >/dev/null 2>&1 || return 0
  [ "${#args[@]}" -ge 4 ] || return 0
  "$bin" collect-node --node "gpw-$1" "${args[@]}" --cluster-cidr 10.231.0.0/16 --allow-skipped \
    --out "$RESULTS/rec/events/connections-$1.jsonl" >"$STEP_DIR/collect-node-$1.log" 2>&1 || note "collect-node on the ss output of $1: see collect-node-$1.log"
}
# A case whose step was stopped has no end yet: sacct knows it.
close_labels() {
  [ -s "$RESULTS/rec/labels.jsonl" ] || return 0
  python3 -I -c 'import json,os,sys
path, sacct = sys.argv[1:3]
jobs = {f[0]: f for f in (l.rstrip("\n").split("|") for l in open(sacct)) if len(f) > 6}
out = []
for line in open(path):
    rec = json.loads(line)
    job = jobs.get(rec["jobId"])
    if not rec["end"] and job:
        rec.update(start=job[5] + "Z", end=job[6] + "Z", state=job[4])
    out.append(json.dumps(rec) + "\n")
open(path + ".part", "w").write("".join(out))
os.replace(path + ".part", path)' "$RESULTS/rec/labels.jsonl" "$RESULTS/rec/sacct.txt"
}
step_agent_stop() {
  local n m peers=() d rc
  mkdir -p "$RESULTS/rec"
  # A job that is still running ends now, so that the records have its end.
  rm -f "$RESULTS/rec/long-job"
  cancel_leftovers
  sleep 5
  rec_pull
  for n in gpu1 gpu2 ctl; do node "$n" slurm-node.sh rec-stop || note "could not stop the recorders on $n"; done
  # Again: what the recorders wrote between the fetch and their stop.
  rec_pull
  clocks agent-stop
  cp "$RESULTS/clocks.tsv" "$RESULTS/clock-sync.txt" "$RESULTS/rec/"
  [ ! -f "$RESULTS/binaries.tsv" ] || cp "$RESULTS/binaries.tsv" "$RESULTS/rec/"
  for m in $NODES; do
    peers+=(--peer "10.231.0.$(addr_of "$m")=gpw-$m" --peer "$(pub_of "$m")=gpw-$m")
  done
  : >"$RESULTS/rec/flows.jsonl"
  for n in gpu1 gpu2 ctl; do
    d="$RESULTS/rec/raw-private/$n/var/lib/gpuwarden-rec"
    [ -s "$d/cpu.tsv" ] || [ -s "$d/cgroup.tsv" ] || { note "no recording from $n"; continue; }
    python3 -I "$KIT_DIR/labnet.py" flows --node "gpw-$n" --self "10.231.0.$(addr_of "$n"),$(pub_of "$n")" "${peers[@]}" \
      --in "$d/conntrack.log" --dump "$d/conntrack.table" >>"$RESULTS/rec/flows.jsonl" || note "no flow records from $n"
    for m in cpu cgroup; do cp "$d/$m.tsv" "$RESULTS/rec/$m-$n.tsv"; done
    node_events "$n" "$d"
    [ "$n" != ctl ] || continue
    cp "$d/agent.jsonl" "$RESULTS/rec/agent-$n.jsonl"
    for m in dcgm smi gpu-procs; do cp "$d/$m.tsv" "$RESULTS/rec/$m-$n.tsv"; done
    for m in procs.jsonl agent-metrics.tsv gpu-facts.txt devices.txt; do
      if [ -f "$d/$m" ]; then cp "$d/$m" "$RESULTS/rec/${m%.*}-$n.${m##*.}"; else note "$n: no $m"; fi
    done
    note "$n: $(wc -l <"$d/agent.jsonl" | tr -d ' ') agent records, $(wc -l <"$d/cpu.tsv" | tr -d ' ') CPU samples, $(wc -l <"$d/dcgm.tsv" | tr -d ' ') exporter and $(wc -l <"$d/smi.tsv" | tr -d ' ') nvidia-smi lines"
  done
  # The export states its own period: from the first record to now.
  # The pool stand-in as a list entry, for rules that match a list.
  printf 'pools:\n  - 10.231.1.1:3333\n' >"$RESULTS/rec/lists.yaml"
  date -u +%FT%TZ >"$RESULTS/rec/end"
  printf 'sacct -a -D -X -S %s -E %s (UTC)\n' "$(sed 's/Z$//' "$RESULTS/rec/start")" "$(sed 's/Z$//' "$RESULTS/rec/end")" >"$RESULTS/rec/sacct-period.txt"
  sacct -a -D -X -P -S "$(sed 's/Z$//' "$RESULTS/rec/start")" -E now \
    -o JobID,User,Account,Partition,State,Start,End,NodeList,AllocTRES,Cluster >"$RESULTS/rec/sacct.txt" || fail "no sacct output"
  close_labels || note "could not complete the labels from sacct"
  rm -f "$RESULTS/rec/labels.jsonl.lock"
  note "$(wc -l <"$RESULTS/rec/flows.jsonl" | tr -d ' ') flow records, $(($(wc -l <"$RESULTS/rec/sacct.txt") - 1)) jobs"
  for n in gpu1 gpu2; do
    [ -s "$RESULTS/rec/dcgm-$n.tsv" ] || [ -s "$RESULTS/rec/smi-$n.tsv" ] || fail "$n has no GPU samples"
  done
  pass "recordings are in rec/"
}

# A first read with the binary of this run. The recordings can be judged again
# later with a newer one.
step_judge() {
  local r="$RESULTS/rec" f jobs=() rc=0
  [ -s "$r/sacct.txt" ] && [ -s "$r/end" ] || cant "no recordings: run agent-stop first"
  for f in "$r"/scontrol/*.json; do [ -s "$f" ] && jobs+=(--scontrol-jobs "$f"); done
  local extra=(--lists "$r/lists.yaml")
  if "$GPUWARDEN" correlate --help 2>&1 | grep -- '--events' >/dev/null; then
    for f in "$r"/events/*.jsonl; do [ -s "$f" ] && extra+=(--events "$f"); done
  fi
  # The controller is also a node with a job here, so the scheduler's own
  # traffic and the kit's SSH would look like traffic of that tenant. This first
  # read leaves them out; rec/flows.jsonl keeps them.
  python3 -I -c 'import json,sys
for line in open(sys.argv[1]):
    r = json.loads(line)
    control = r["peerScope"] == "cluster" and r["peerPort"] in (22, 6817, 6818, 6819)
    if not (control and "gpw-ctl" in (r["node"], r.get("peerNode"))):
        sys.stdout.write(line)' "$r/flows.jsonl" >"$STEP_DIR/flows-judged.jsonl" || cant "cannot read flows.jsonl"
  # What this binary cannot judge is said, so that silence is not read as clean.
  local rule missing=() events=0
  for f in "$r"/events/*.jsonl; do [ ! -s "$f" ] || events=1; done
  for rule in XLR-001 XLR-002 XLR-030; do
    grep -a -q "$rule" "$GPUWARDEN" || missing+=("NOT JUDGED: $rule, this binary does not have the rule")
  done
  if ! "$GPUWARDEN" correlate --help 2>&1 | grep -- '--events' >/dev/null; then
    missing+=("NOT JUDGED: XLR-030, this binary has no correlate --events")
  elif [ "$events" = 0 ]; then
    missing+=("NOT JUDGED: XLR-030, there are no event records (collect-node)")
  fi
  note "judged by $("$GPUWARDEN" version 2>&1 | head -n 1)"
  for rule in "${missing[@]}"; do note "$rule"; done
  "$GPUWARDEN" correlate "${extra[@]}" --telemetry "$r/agent-gpu1.jsonl" --telemetry "$r/agent-gpu2.jsonl" \
    --sacct "$r/sacct.txt" --sacct-span "$(sed 's/Z$//' "$r/start")/$(sed 's/Z$//' "$r/end")" --flows "$STEP_DIR/flows-judged.jsonl" "${jobs[@]}" \
    --slurm-nodes 'gpw-gpu[1-2]' --slurm-nodes gpw-ctl --gpu-constrained-nodes 'gpw-gpu[1-2]' --gpu-index-nodes 'gpw-gpu[1-2]' \
    --host-allow /usr/bin/dcgm-exporter,/usr/bin/nv-hostengine,/usr/bin/nvidia-persistenced \
    --allow-skipped --json "$r/correlate.json" >"$r/correlate.txt" 2>&1 || rc=$?
  if [ "${#missing[@]}" -gt 0 ]; then
    { printf '%s\n' "${missing[@]}"; cat "$r/correlate.txt"; } >"$r/correlate.txt.part" && mv "$r/correlate.txt.part" "$r/correlate.txt"
  fi
  cat "$r/correlate.txt"
  [ -s "$r/correlate.json" ] || cant "correlate wrote no report (exit $rc)"
  for f in gpu1 gpu2; do
    "$GPUWARDEN" anomaly --in "$r/agent-$f.jsonl" --idle-after 10m >"$r/anomaly-$f.txt" 2>&1 || true
  done
  python3 -I -c 'import json,sys
for f in json.load(open(sys.argv[1])).get("findings") or []:
    print(f.get("ruleId"), f.get("severity"), f.get("node", ""), f.get("tenant", ""))' "$r/correlate.json" >"$STEP_DIR/findings.txt" || true
  pass "correlate: $(grep -c . "$STEP_DIR/findings.txt") finding(s); compare rec/correlate.txt with rec/labels.jsonl by hand"
}

step_sanitize() {
  local out="$RESULTS-share"
  # Again: the GPU serials can only be read once the driver is there.
  words || note "not every machine could be asked for its names"
  claim_folder "$out"
  rm -rf "$out"
  install -d -m 0700 "$out"
  : >"$out/$MARKER"
  rc_of python3 -I "$KIT_DIR/sanitize.py" "$RESULTS" "$out" --words "$LAB_HOME/private-words" --keep 10.231.0.0/16 \
    --keep gpw-ctl --keep gpw-login --keep gpw-gpu1 --keep gpw-gpu2
  [ "$RC" = 0 ] || { rm -rf "$out"; fail "the shared copy still held an identifier, or a recording was left out, and was removed (see output.log)"; }
  pass "shareable copy in $out (read it before anything goes into the repo)"
}

# A gate that does not pass ends the run: the later steps need it.
GATE_STOP_MSG="STOP: a step that the later ones need did not pass. Its note says why."

#    name          limit needs                   flag   title
step preflight       300 -                       gate   "four machines, two of them with a GPU"
step prereqs         900 preflight               -      "packages, names and tenant users"
step driver         1200 prereqs                 gate   "NVIDIA driver (keeps the one that is there)"
step build           900 prereqs                 gate   "gpuwarden on every machine"
step network         300 prereqs                 -      "WireGuard mesh, only SSH open from outside"
step network-keep    120 network                 -      "keep the firewall"
step gpu-env        1500 driver                  -      "PyTorch and dcgm-exporter"
step slurm-build    1500 prereqs                 gate   "build Slurm and pam_slurm_adopt"
step slurm-deploy    900 slurm-build,network-keep,build - "controller, accounting, two nodes"
step tenants         600 slurm-deploy            -      "two tenants, jobs and accounting"
step smoke           600 tenants,gpu-env         gate   "a short CUDA job per GPU node, seen by exporter and agent"
step extra-access   1200 tenants,gpu-env,smoke   -      "device access of jobs, confined and not; who holds the GPUs"
step scan-rules      900 tenants                 -      "every Slurm rule, wrong and right"
step agent-start     300 tenants,gpu-env,smoke   -      "start recording"
step adopt           900 agent-start             -      "SSH sessions and jobs, with and without pam_slurm_adopt"
step rec-1          2700 agent-start             -      "recording: steady training, miner stand-in"
step rec-2          2700 agent-start             -      "recording: late process, bursty, idle holder"
step rec-3          7800 agent-start             -      "recording: data preparation, end of the CPU stand-in"
step agent-stop      600 -                       always "stop recording, flows and accounting"
step extra-loads    1800 tenants,gpu-env,smoke   -      "flat load, two jobs on a GPU, array, srun beside batch"
step extra-idle     2700 tenants,gpu-env,smoke   -      "idle node, after a job, diagnostics, prolog between jobs"
step extra-procs     900 tenants,gpu-env,smoke   -      "a job with thousands of processes"
step judge           600 -                       always "correlate and anomaly on the recordings"
step versions         60 -                       always "versions"
step sanitize        300 -                       always "copy without host names, addresses and ids"

run_session "$@"
