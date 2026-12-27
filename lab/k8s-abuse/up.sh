#!/usr/bin/env bash
# Creates the lab: a kind cluster with API audit logging, NetObserv exporting
# every flow to Kafka, the gpuwarden agent, a sink that stands for the outside
# and two client machines on two networks. Delete it with down.sh.
# Needs kind, kubectl, helm and docker, and the image gpuwarden:lab built from
# this repository. Run from this directory.
set -euo pipefail
# shellcheck source=env.sh
. ./env.sh

for tool in kind kubectl helm docker; do
  command -v "$tool" >/dev/null || die "$tool is not installed"
done
if kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then die "cluster $CLUSTER exists, run down.sh first"; fi
docker image inspect "$AGENT_IMAGE" >/dev/null 2>&1 || die "build $AGENT_IMAGE first"
free=$(df --output=avail -BG / | tail -1 | tr -dc 0-9)
[ "$free" -ge 60 ] || die "less than 60 GB free"
mkdir -p "$WORK/audit"

cat > "$WORK/kind.yaml" <<YAML
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
    kubeadmConfigPatches:
      - |
        kind: ClusterConfiguration
        apiServer:
          extraArgs:
            audit-log-path: /var/log/kubernetes/audit.log
            audit-policy-file: /etc/kubernetes/policies/audit-policy.yaml
          extraVolumes:
            - {name: audit-policy, hostPath: /etc/kubernetes/policies, mountPath: /etc/kubernetes/policies, readOnly: true, pathType: DirectoryOrCreate}
            - {name: audit-log, hostPath: /var/log/kubernetes, mountPath: /var/log/kubernetes, pathType: DirectoryOrCreate}
    extraMounts:
      - {hostPath: $PWD/audit-policy.yaml, containerPath: /etc/kubernetes/policies/audit-policy.yaml, readOnly: true}
  # The agent's DaemonSet runs on nodes with this label. There is no GPU here.
  - role: worker
    labels: {lab: a, nvidia.com/gpu.present: "true"}
  - role: worker
    labels: {lab: b, nvidia.com/gpu.present: "true"}
YAML
kind create cluster --name "$CLUSTER" --config "$WORK/kind.yaml" --image "$NODE_IMAGE" --kubeconfig "$KUBECONFIG_FILE" --wait 3m
nodes=$(kind get nodes --name "$CLUSTER")
for node in $nodes; do docker update --cpus 8 --memory 8g --memory-swap 8g "$node" >/dev/null; done

# The outside, and two places a user can work from.
docker network create --internal --subnet "$OUTSIDE_NET" gw-lab-outside >/dev/null
docker network create --internal --subnet "$HOME_NET" gw-lab-home >/dev/null
docker network create --internal --subnet "$AWAY_NET" gw-lab-away >/dev/null
i=11
for node in $nodes; do docker network connect --ip "198.51.100.$i" gw-lab-outside "$node"; i=$((i+1)); done
docker network connect gw-lab-home "$CLUSTER-control-plane"
docker network connect gw-lab-away "$CLUSTER-control-plane"
docker run -d --name gw-lab-sink --network gw-lab-outside --ip "$SINK_IP" --cpus 4 --memory 512m \
  "$TOOL_IMAGE" -u TCP-LISTEN:8080,fork,reuseaddr /dev/null >/dev/null
docker run -d --name gw-lab-laptop --network gw-lab-home --cpus 1 --memory 512m --entrypoint sleep "$NODE_IMAGE" infinity >/dev/null
docker run -d --name gw-lab-elsewhere --network gw-lab-away --cpus 1 --memory 512m --entrypoint sleep "$NODE_IMAGE" infinity >/dev/null

docker pull -q "$TOOL_IMAGE" >/dev/null
docker pull -q "$KAFKA_IMAGE" >/dev/null
kind load docker-image --name "$CLUSTER" "$TOOL_IMAGE" "$AGENT_IMAGE"

h install cert-manager cert-manager --repo https://charts.jetstack.io --version "$CERT_MANAGER" \
  -n cert-manager --create-namespace --set crds.enabled=true --wait --timeout 5m
h install trust-manager trust-manager --repo https://charts.jetstack.io --version "$TRUST_MANAGER" \
  -n cert-manager --wait --timeout 5m
h install netobserv netobserv-operator --repo https://netobserv.io/static/helm/ --version "$NETOBSERV_CHART" \
  -n netobserv --create-namespace --set standaloneConsole.enable=false \
  --set operator.installNetworkPolicy=false --wait --timeout 8m

sed "s|KAFKA_IMAGE|$KAFKA_IMAGE|" kafka.yaml | k apply -f -
k -n netobserv rollout status deploy/kafka --timeout=5m
topic create
k apply -f flowcollector.yaml

k apply -f ../../deploy/agent/00-namespace.yaml -f ../../deploy/agent/01-serviceaccount.yaml -f ../../deploy/agent/02-rbac.yaml
# No DCGM exporter here: there is no GPU.
sed -e "s|image: ghcr.io/gustcol/gpuwarden:.*|image: $AGENT_IMAGE|" -e '/--dcgm-url=/d' \
  ../../deploy/agent/03-daemonset.yaml | k apply -f -
k -n gpuwarden-system rollout status ds/gpuwarden-agent --timeout=5m
# A DaemonSet that matches no node also counts as rolled out.
[ "$(k -n gpuwarden-system get ds gpuwarden-agent -o jsonpath='{.status.numberReady}')" = 2 ] ||
  die "the agent does not run on both workers"
k -n netobserv-privileged rollout status ds/netobserv-ebpf-agent --timeout=8m
echo UP
