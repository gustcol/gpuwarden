# shellcheck shell=bash
# Shared by the lab scripts. Everything the lab creates starts with gw-lab.
# shellcheck disable=SC2034
CLUSTER=gw-lab
NODE_IMAGE=kindest/node:v1.34.0
TOOL_IMAGE=alpine/socat:1.8.0.3
KAFKA_IMAGE=apache/kafka:4.2.0
CERT_MANAGER=v1.18.2
TRUST_MANAGER=v0.26.0
NETOBSERV_CHART=2.0.3
AGENT_IMAGE=gpuwarden:lab
# Documentation ranges (RFC 5737) on internal docker networks: nothing on them
# reaches another machine.
HOME_NET=192.0.2.0/24
AWAY_NET=203.0.113.0/24
OUTSIDE_NET=198.51.100.0/24
SINK_IP=198.51.100.100
WORK="${WORK:-$PWD/work}"
KUBECONFIG_FILE="$WORK/kubeconfig"

die() { echo "error: $*" >&2; exit 2; }

# Never fall back to another kubeconfig or context.
k() {
  [ -s "$KUBECONFIG_FILE" ] || die "no kubeconfig at $KUBECONFIG_FILE, run up.sh"
  kubectl --kubeconfig "$KUBECONFIG_FILE" --context "kind-$CLUSTER" "$@"
}
h() {
  [ -s "$KUBECONFIG_FILE" ] || die "no kubeconfig at $KUBECONFIG_FILE, run up.sh"
  helm --kubeconfig "$KUBECONFIG_FILE" --kube-context "kind-$CLUSTER" "$@"
}
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# topic create|delete: the Kafka topic that holds the flow export.
topic() {
  k -n netobserv exec deploy/kafka -- /opt/kafka/bin/kafka-topics.sh \
    --bootstrap-server localhost:9092 "--$1" --topic flows >/dev/null
}
