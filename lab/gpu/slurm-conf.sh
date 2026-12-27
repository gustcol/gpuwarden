# shellcheck shell=bash
# The two configurations of the Slurm lab, and how they reach the machines.
# Source from slurm-cluster.sh.

# node_line NODE: NodeName of a compute node, from what slurmd -C said.
hw_of() { grep -o "$2=[0-9]*" "$LAB_HOME/hw-$1" | head -n 1 | cut -d= -f2; }
node_line() { # NODE GRES
  printf 'NodeName=gpw-%s NodeAddr=10.231.0.%s CPUs=%s RealMemory=%s Gres=%s State=UNKNOWN\n' \
    "$1" "$(addr_of "$1")" "$(hw_of "$1" CPUs)" "$(hw_of "$1" RealMemory)" "$2"
}

# The controller as a node without a GPU.
cpu_node_line() {
  printf 'NodeName=gpw-ctl NodeAddr=10.231.0.1 CPUs=%s RealMemory=%s State=UNKNOWN\n' "$(hw_of ctl CPUs)" "$(hw_of ctl RealMemory)"
}

# write_conf good|bad DIR: good keeps tenants apart. bad is wrong on purpose,
# one setting for each rule from GPW-100 to GPW-114.
write_conf() {
  # Three short-lived variations of good, for the extra recordings.
  case "$1" in
    unconfined)
      write_conf good "$2"
      sed -i 's/^ConstrainDevices=yes$/ConstrainDevices=no/' "$2/cgroup.conf"
      return ;;
    shard)
      write_conf good "$2"
      sed -i 's/Gres=gpu:1 /Gres=gpu:1,shard:4 /; s/^GresTypes=gpu$/GresTypes=gpu,shard/' "$2/slurm.conf"
      echo "NodeName=gpw-gpu[1-2] Name=shard Count=4" >>"$2/gres.conf"
      return ;;
    prolog)
      write_conf good "$2"
      echo "Prolog=/etc/slurm/prolog.sh" >>"$2/slurm.conf"
      printf '#!/bin/sh\n# What a site prolog does: ask the GPUs how they are.\nnvidia-smi -q >/dev/null 2>&1\nexit 0\n' >"$2/prolog.sh"
      return ;;
  esac
  local mode="$1" d="$2" gres=gpu:1 yes=yes
  [ "$mode" = good ] || { gres=gpu:1,shard:4; yes=no; }
  mkdir -p "$d"
  {
    cat <<CONF
ClusterName=gpulab
SlurmctldHost=gpw-ctl(10.231.0.1)
AuthType=auth/munge
SlurmUser=root
SlurmdUser=root
SelectType=select/cons_tres
DefMemPerCPU=512
ReturnToService=2
StateSaveLocation=/var/spool/slurmctld
SlurmdSpoolDir=/var/spool/slurmd
SlurmctldLogFile=/var/log/slurm/slurmctld.log
SlurmdLogFile=/var/log/slurm/slurmd.log
AccountingStorageType=accounting_storage/slurmdbd
AccountingStorageHost=gpw-ctl
AccountingStorageTRES=gres/gpu
JobAcctGatherType=jobacct_gather/cgroup
MetricsType=metrics/openmetrics
CONF
    if [ "$mode" = good ]; then
      cat <<CONF
ProctrackType=proctrack/cgroup
TaskPlugin=task/cgroup,task/affinity
PrologFlags=Contain
SelectTypeParameters=CR_Core_Memory
GresTypes=gpu
PrivateData=jobs,usage,users,accounts
AccountingStorageEnforce=associations,limits,qos,safe
Epilog=/etc/slurm/epilog.sh
CONF
      [ "${LAB_NO_TMPFS:-0}" = 1 ] || echo NamespaceType=namespace/tmpfs
    else
      cat <<CONF
ProctrackType=proctrack/linuxproc
TaskPlugin=task/affinity
SelectTypeParameters=CR_Core
GresTypes=gpu,shard
PrivateData=none
CONF
    fi
    node_line gpu1 "$gres"
    node_line gpu2 "$gres"
    cpu_node_line
    if [ "$mode" = good ]; then
      echo "PartitionName=gpu Nodes=gpw-gpu[1-2] Default=YES MaxTime=240 State=UP ExclusiveUser=YES"
      echo "PartitionName=cpu Nodes=gpw-ctl MaxTime=240 State=UP ExclusiveUser=YES"
    else
      echo "PartitionName=gpu Nodes=gpw-gpu[1-2] Default=YES MaxTime=240 State=UP OverSubscribe=YES"
      echo "PartitionName=cpu Nodes=gpw-ctl MaxTime=240 State=UP OverSubscribe=YES"
    fi
  } >"$d/slurm.conf"
  cat >"$d/cgroup.conf" <<CONF
CgroupPlugin=cgroup/v2
ConstrainCores=$yes
ConstrainRAMSpace=$yes
ConstrainDevices=$yes
CONF
  echo "NodeName=gpw-gpu[1-2] Name=gpu File=/dev/nvidia0" >"$d/gres.conf"
  [ "$mode" = good ] || echo "NodeName=gpw-gpu[1-2] Name=shard Count=4" >>"$d/gres.conf"
  printf 'AutoBasePath=true\nBasePath=/var/spool/slurm-tmpfs\n' >"$d/job_container.conf"
  cat >"$d/epilog.sh" <<EPILOG
#!/bin/sh
"$GPUWARDEN" node-check --always-exit-zero --format json --ending-job "\$SLURM_JOB_ID" \\
  >"/var/log/slurm/node-check-\$SLURM_JOB_ID.json" 2>&1
exit 0
EPILOG
}

nodes_idle() { [ "$(sinfo -h -N -o '%N %T' | grep -c ' idle$')" = 3 ]; }

# push_conf good|bad: write it, copy it everywhere, restart, wait for two idle nodes.
push_conf() {
  local mode="$1" d="$LAB_HOME/conf-$1" n
  write_conf "$mode" "$d"
  for n in ctl login gpu1 gpu2; do
    tar -C "$d" -c . | on "$n" sh -c 'mkdir -p /etc/slurm && tar -x -C /etc/slurm --no-same-owner && cd /etc/slurm && chmod 644 slurm.conf cgroup.conf gres.conf job_container.conf && chmod 755 . epilog.sh && { [ ! -f prolog.sh ] || chmod 755 prolog.sh; }' \
      || fail "could not copy the $mode configuration to $n"
  done
  run systemctl restart slurmctld || fail "slurmctld did not start with the $mode configuration"
  for n in gpu1 gpu2 ctl; do
    on "$n" systemctl restart slurmd || fail "slurmd did not start on $n with the $mode configuration"
  done
  sleep 5
  scontrol update nodename='gpw-gpu[1-2],gpw-ctl' state=resume >/dev/null 2>&1 || true
  until_ok 90 nodes_idle || {
    sinfo -R || true
    on gpu1 tail -n 30 /var/log/slurm/slurmd.log || true
    fail "the nodes did not come back idle with the $mode configuration"
  }
}
