# shellcheck shell=bash
# Slurm on one node with the real GPU (session 2). Source after lib.sh.

SLURM_PREFIX="${SLURM_PREFIX:-/opt/slurm}"
SLURM_ETC="${SLURM_ETC:-/etc/slurm}"
SLURM_OUT=/var/log/gpuwarden-lab

slurm_path() { export PATH="$SLURM_PREFIX/bin:$SLURM_PREFIX/sbin:$PATH"; }
node_short() { hostname -s; }
node_idle() { sinfo -h -N -o '%T' | grep -x 'idle' >/dev/null; }

slurm_cgroup_conf() { # yes|no
  cat >"$SLURM_ETC/cgroup.conf" <<CONF
CgroupPlugin=autodetect
ConstrainCores=yes
ConstrainRAMSpace=yes
ConstrainDevices=$1
CONF
}

slurm_restart() {
  run systemctl restart slurmctld slurmd
  until_ok 90 node_idle || { sinfo -R || true; tail -n 30 /var/log/slurmd.log || true; fail "the node did not come back idle"; }
}

step_slurm_install() {
  slurm_path
  local cpus mem hw dev="${SLURM_GPU_DEV:-/dev/nvidia0}"
  if [ ! -e "$dev" ] && [ "${LAB_ALLOW_NO_GPU:-0}" = 1 ]; then
    # Test machines only: a stand-in that opens without a driver (the numbers of
    # /dev/full, not NVIDIA's).
    mknod -m 0666 "$dev" c 1 7
    note "LAB_ALLOW_NO_GPU=1: made a $dev without a driver behind it"
  fi
  [ -e "$dev" ] || cant "no $dev: the driver step must work first"
  apt_install build-essential pkg-config bzip2 munge libmunge-dev libdbus-1-dev libhwloc-dev libbpf-dev libjson-c-dev
  if [ ! -x "$SLURM_PREFIX/sbin/slurmd" ] || ! "$SLURM_PREFIX/sbin/slurmd" -V | grep "$SLURM_VERSION" >/dev/null; then
    set_aside "$LAB_HOME/slurm-src"; mkdir -p "$LAB_HOME/slurm-src"
    run tar -C "$LAB_HOME/slurm-src" --strip-components=1 -xjf "$DL/slurm-$SLURM_VERSION.tar.bz2"
    (
      cd "$LAB_HOME/slurm-src"
      ./configure --prefix="$SLURM_PREFIX" --sysconfdir="$SLURM_ETC" >"$STEP_DIR/configure.log" 2>&1
      make -j"$(nproc)" >"$STEP_DIR/make.log" 2>&1
      make install >"$STEP_DIR/install.log" 2>&1
    ) || { tail -n 30 "$STEP_DIR"/*.log; fail "Slurm did not build"; }
  fi
  [ -f "$SLURM_PREFIX/lib/slurm/cgroup_v2.so" ] || fail "built without the cgroup v2 plugin, so devices cannot be constrained"
  mkdir -p "$SLURM_ETC" /var/spool/slurmctld /var/spool/slurmd "$SLURM_OUT" "$LAB_HOME/slurm"
  hw="$("$SLURM_PREFIX/sbin/slurmd" -C | head -n 1)"
  cpus="$(printf '%s' "$hw" | grep -o 'CPUs=[0-9]*' | cut -d= -f2)"
  mem="$(printf '%s' "$hw" | grep -o 'RealMemory=[0-9]*' | cut -d= -f2)"
  cat >"$SLURM_ETC/slurm.conf" <<CONF
ClusterName=gpulab
SlurmctldHost=$(node_short)
AuthType=auth/munge
SlurmUser=root
SlurmdUser=root
ProctrackType=proctrack/cgroup
TaskPlugin=task/cgroup,task/affinity
SelectType=select/cons_tres
SelectTypeParameters=CR_Core_Memory
DefMemPerCPU=512
GresTypes=gpu
ReturnToService=2
StateSaveLocation=/var/spool/slurmctld
SlurmdSpoolDir=/var/spool/slurmd
SlurmctldLogFile=/var/log/slurmctld.log
SlurmdLogFile=/var/log/slurmd.log
Epilog=$LAB_HOME/slurm/epilog.sh
NodeName=$(node_short) CPUs=$cpus RealMemory=$mem Gres=gpu:1 State=UNKNOWN
PartitionName=gpu Nodes=$(node_short) Default=YES MaxTime=60 State=UP
CONF
  printf 'Name=gpu File=%s\n' "$dev" >"$SLURM_ETC/gres.conf"
  chmod 644 "$SLURM_ETC"/*.conf
  slurm_cgroup_conf yes
  chmod 644 "$SLURM_ETC/cgroup.conf"
  # node-check as the epilog of every job: report only, never drain the node.
  cat >"$LAB_HOME/slurm/epilog.sh" <<EPILOG
#!/bin/sh
"$GPUWARDEN" node-check --always-exit-zero --format json --ending-job "\$SLURM_JOB_ID" \\
  --slurm-conf-dir "$SLURM_ETC" >"$SLURM_OUT/epilog-\$SLURM_JOB_ID.json" 2>&1
exit 0
EPILOG
  chmod 755 "$LAB_HOME/slurm/epilog.sh"
  cp "$LAB_HOME/slurm-src/etc/slurmctld.service" "$LAB_HOME/slurm-src/etc/slurmd.service" /etc/systemd/system/
  # The upstream unit runs the controller as a slurm user; this lab has none.
  mkdir -p /etc/systemd/system/slurmctld.service.d
  printf '[Service]\nUser=root\nGroup=root\n' >/etc/systemd/system/slurmctld.service.d/lab.conf
  : >"$LAB_HOME/slurm-installed"
  run systemctl daemon-reload
  run systemctl enable --now munge
  run systemctl enable slurmctld slurmd
  slurm_restart
  pass "Slurm $SLURM_VERSION, one node, one GPU in gres.conf"
}

# Opening the device file tells what the cgroup allows. dd's "records out" line
# means it opened, "Operation not permitted" means fenced off. Anything else
# shows neither.
job_can_open() { # srun options...
  local out
  out="$(srun -t 2 "$@" sh -c "nvidia-smi -L 2>&1 | head -n 3; dd if=${SLURM_GPU_DEV:-/dev/nvidia0} of=/dev/null count=0 2>&1 || true")" \
    || fail "srun $* did not run"
  printf '%s\n' "$out"
  if printf '%s' "$out" | grep 'records out' >/dev/null; then return 0; fi
  if printf '%s' "$out" | grep 'Operation not permitted' >/dev/null; then return 1; fi
  cant "dd neither opened the GPU device nor was refused, so the job shows nothing"
}
gpu_fencing_state() { # JSON
  python3 -I -c 'import json,sys
print(next(c["state"] for c in json.load(open(sys.argv[1]))["checks"] if c["id"] == "gpu-fencing"))' "$1"
}
slurm_look() { # NAME: scan and node-check as they are now
  "$GPUWARDEN" scan --slurm --json "$STEP_DIR/$1-scan.json" >"$STEP_DIR/$1-scan.txt" 2>&1 || true
  [ -s "$STEP_DIR/$1-scan.json" ] || { cat "$STEP_DIR/$1-scan.txt"; fail "scan --slurm wrote no report"; }
  "$GPUWARDEN" node-check --format json --slurm-conf-dir "$SLURM_ETC" >"$STEP_DIR/$1-node-check.json" || true
}

step_slurm_gpu() {
  slurm_path
  local bad=0 fence
  trap 'slurm_cgroup_conf yes; systemctl restart slurmctld slurmd || true' EXIT

  slurm_cgroup_conf no
  slurm_restart
  slurm_look off
  if job_can_open; then note "ConstrainDevices=no: a job without --gres opens the GPU (positive control)"
  else fail "ConstrainDevices=no and the job was still fenced off, so the control shows nothing"; fi
  has_rule_file "$STEP_DIR/off-scan.json" GPW-100 || { note "GPW-100 did not fire with ConstrainDevices=no"; bad=1; }
  fence="$(gpu_fencing_state "$STEP_DIR/off-node-check.json")"
  [ "$fence" = critical ] || { note "node-check gpu-fencing is '$fence' with ConstrainDevices=no, expected critical"; bad=1; }

  slurm_cgroup_conf yes
  slurm_restart
  slurm_look on
  if job_can_open; then fail "ConstrainDevices=yes and a job without --gres still opens the GPU"
  else note "ConstrainDevices=yes: a job without --gres cannot open the GPU"; fi
  job_can_open --gres=gpu:1 || fail "a job with --gres=gpu:1 cannot open the GPU it asked for"
  note "a job with --gres=gpu:1 opens it"
  ! has_rule_file "$STEP_DIR/on-scan.json" GPW-100 || { note "GPW-100 fired with ConstrainDevices=yes"; bad=1; }
  fence="$(gpu_fencing_state "$STEP_DIR/on-node-check.json")"
  [ "$fence" = ok ] || { note "node-check gpu-fencing is '$fence' with ConstrainDevices=yes, expected ok"; bad=1; }
  [ "$bad" = 0 ] || fail "GPUWarden did not report what the cluster does"
  pass "GPW-100 and node-check follow ConstrainDevices"
}
has_rule_file() {
  python3 -I -c 'import json,sys
sys.exit(0 if any(f["ruleId"] == sys.argv[2] for f in json.load(open(sys.argv[1]))["findings"]) else 1)' "$1" "$2"
}

step_slurm_epilog() {
  slurm_path
  local job f
  rm -f "$SLURM_OUT"/epilog-*.json
  job="$(sbatch --parsable -t 2 --gres=gpu:1 -o "$STEP_DIR/job.out" --wrap 'sleep 2')"
  f="$SLURM_OUT/epilog-$job.json"
  until_ok 90 test -s "$f" || fail "the epilog of job $job wrote nothing"
  sleep 2
  cp "$f" "$STEP_DIR/epilog.json"
  cat "$STEP_DIR/epilog.json"
  python3 -I -c 'import json,sys
for c in json.load(open(sys.argv[1]))["checks"]:
    if c["state"] not in ("ok", "not_applicable", "skipped"):
        print(c["id"], c["state"], c.get("message", ""))' "$STEP_DIR/epilog.json" >"$STEP_DIR/epilog-problems.txt" \
    || fail "the epilog output is not node-check JSON"
  cat "$STEP_DIR/epilog-problems.txt"
  [ "$(gpu_fencing_state "$STEP_DIR/epilog.json")" = ok ] || fail "node-check in the epilog does not report gpu-fencing ok"
  until_ok 60 node_idle || fail "the node is not idle after the epilog"
  pass "node-check ran in the epilog of job $job; other states: $(tr '\n' ';' <"$STEP_DIR/epilog-problems.txt" | cut -c1-300)"
}
