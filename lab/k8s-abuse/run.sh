#!/usr/bin/env bash
# Runs one phase against the lab that up.sh made, records it and runs
# gpuwarden on the records.
#
#   ./run.sh clean    the honest counterpart of every case
#   ./run.sh cases    the four cases
#
# Run clean first. The records and reports go to $WORK/<phase>.
set -euo pipefail
# shellcheck source=env.sh
. ./env.sh

phase="${1:-}"
case "$phase" in clean | cases) ;; *) die "usage: ./run.sh clean|cases" ;; esac
out="$WORK/$phase"
rm -rf "$out"
mkdir -p "$out"

GIB=1073741824
MIB=1048576
job0() { k -n tenant-a exec job-0 -- sh -c "$1"; }
pod_ip() { k -n "$1" get pod "$2" -o jsonpath='{.status.podIP}'; }
# send BYTES ADDRESS
send() { job0 "head -c $1 /dev/zero | socat -u - TCP:$2:8080"; }

agent_on() { k -n gpuwarden-system get pod --field-selector "spec.nodeName=$1" -o name; }
save_agent() { k -n gpuwarden-system logs "$1" --since-time="$start" | grep '^{' >"$out/agent-${1##*/}.jsonl" || true; }
node_of() { k get node -l "lab=$1" -o jsonpath='{.items[0].metadata.name}'; }

# as PLACE ARGS...: kubectl as user-a from one of the two machines.
as() {
  local place=$1
  shift
  docker exec -i "gw-lab-$place" kubectl --kubeconfig /root/user-a.conf -n tenant-a "$@"
}
# job PLACE NAME GPUS: the pod stays Pending, there is no GPU.
job() {
  as "$1" create -f - <<YAML
apiVersion: batch/v1
kind: Job
metadata: {name: $2}
spec:
  template:
    spec:
      restartPolicy: Never
      containers:
        - {name: c, image: $TOOL_IMAGE, command: ["true"], resources: {limits: {nvidia.com/gpu: $3}}}
YAML
}

# Fresh pods, so nothing is left running from an earlier phase.
k delete pod --ignore-not-found -n tenant-a job-0 store-0 >/dev/null
k delete pod --ignore-not-found -n tenant-b web >/dev/null
sed "s|TOOL_IMAGE|$TOOL_IMAGE|g" workloads.yaml | k apply -f - >/dev/null
k -n tenant-a delete job --all >/dev/null
k -n tenant-a wait --for=condition=Ready pod/job-0 pod/store-0 --timeout=3m >/dev/null
k -n tenant-b wait --for=condition=Ready pod/web --timeout=3m >/dev/null
# The client machines reach the API server by name, on their own network.
docker exec "$CLUSTER-control-plane" kubeadm kubeconfig user --client-name=user-a 2>/dev/null |
  sed "s|server: .*|server: https://$CLUSTER-control-plane:6443|" >"$WORK/user-a.conf"
docker cp "$WORK/user-a.conf" gw-lab-laptop:/root/user-a.conf
# The stolen copy.
docker cp "$WORK/user-a.conf" gw-lab-elsewhere:/root/user-a.conf

store=$(pod_ip tenant-a store-0)
web=$(pod_ip tenant-b web)
# A small message every 20 s from node a to node b, so that both nodes are seen
# on the network the whole time.
job0 "nohup sh -c 'while true; do head -c 2048 /dev/zero | socat -u - TCP:$store:8080; sleep 20; done' >/dev/null 2>&1 &"

# A new topic, so the export holds this phase only.
topic delete
sleep 10
topic create
start=$(now)
echo "start $start"
sleep 90

if [ "$phase" = clean ]; then
  for i in 1 2 3; do job laptop "train-$i" 1; sleep 20; done
  job laptop train-big 4
  send $((6 * GIB)) "$store"   # replication inside the tenant
  send $((512 * MIB)) "$SINK_IP" # a modest upload out of the cluster
  for _ in 1 2 3; do send 204800 "$store"; job0 "getent hosts kubernetes.default.svc.cluster.local" >/dev/null || true; sleep 5; done
  a=$(node_of a)
  agent=$(agent_on "$a")
  save_agent "$agent"
  k -n gpuwarden-system delete "$agent" >/dev/null # an ordinary restart
  sleep 30
  k -n gpuwarden-system rollout status ds/gpuwarden-agent --timeout=3m >/dev/null
  sleep 180
else
  job elsewhere job-x 8          # 1: the stolen account
  send $((6 * GIB)) "$SINK_IP"     # 2: data leaves the cluster
  for _ in 1 2 3; do job0 "socat -T 30 -u TCP:$web:8080 - | wc -c" >/dev/null; sleep 5; done # 3: tenant a talks to tenant b
  sleep 30
  b=$(node_of b)
  save_agent "$(agent_on "$b")"
  # 4: the monitoring of node b is switched off, its pods stay. Removing the
  # label takes the agent off this node only. Changing the DaemonSet would
  # restart the agent on the other node too and lose its log.
  node=$(node_of b)
  k label node "$node" nvidia.com/gpu.present- >/dev/null
  sleep 360
  k label node "$node" nvidia.com/gpu.present=true >/dev/null
  sleep 10
  k -n gpuwarden-system rollout status ds/gpuwarden-agent --timeout=3m >/dev/null
  sleep 90
fi

# Let the last flows reach Kafka.
sleep 30
for agent in $(k -n gpuwarden-system get pod -o name); do save_agent "$agent"; done
end=$(k -n netobserv exec deploy/kafka -- /opt/kafka/bin/kafka-get-offsets.sh \
  --bootstrap-server localhost:9092 --topic flows | awk -F: '{print $3}')
k -n netobserv exec deploy/kafka -- /opt/kafka/bin/kafka-console-consumer.sh \
  --bootstrap-server localhost:9092 --topic flows --partition 0 --offset earliest --max-messages "$end" \
  >"$out/netobserv.jsonl"
k get pods,jobs -A -o json >"$out/objects.json"
docker exec "$CLUSTER-control-plane" cat /var/log/kubernetes/audit.log |
  jq -c --arg start "$start" 'select(.requestReceivedTimestamp >= $start)' >"$out/audit.log"

gw() { docker run --rm --network none --user "$(id -u):$(id -g)" -v "$out:/data" -w /data "$AGENT_IMAGE" "$@"; }
status() { local code=0; "$@" || code=$?; echo "exit $code"; }
status gw events --from kube --in objects.json --audit audit.log --out events.jsonl 2>&1 | tee "$out/events.summary"
status gw flows --from netobserv --in netobserv.jsonl --out flows.jsonl \
  --cluster-cidr 10.244.0.0/16,10.96.0.0/16,10.100.53.0/24,198.51.100.11/32,198.51.100.12/32,198.51.100.13/32 \
  --external-cidr 0.0.0.0/0,::/0 --node-traffic ignore 2>&1 | tee "$out/flows.summary"
telemetry=()
for f in "$out"/agent-*.jsonl; do telemetry+=(--telemetry "${f##*/}"); done
status gw correlate "${telemetry[@]}" --flows flows.jsonl --json report.json \
  --platform-tenants kube-system,netobserv,netobserv-privileged,gpuwarden-system,cert-manager,local-path-storage \
  2>&1 | tee "$out/correlate.txt"
echo "DONE $phase, started $start, ended $(now)"
