#!/usr/bin/env bash
# Tests charts/gpuwarden without a cluster: lint, render, schema check, the Go
# checks in test/chart and a GPUWarden scan of the rendered objects. It needs
# helm, kubeconform, go and jq. HELM and KUBECONFORM point at other binaries.
# kubeconform downloads the schemas, so it needs the network.
set -euo pipefail
cd "$(dirname "$0")/.."

helm="${HELM:-helm}"
kubeconform="${KUBECONFORM:-kubeconform}"
chart=charts/gpuwarden

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# helm must not see a cluster or the user's own setup.
export KUBECONFIG=/dev/null HELM_CACHE_HOME="$work/cache" \
  HELM_CONFIG_HOME="$work/config" HELM_DATA_HOME="$work/data"

images=(--set image.repository=registry.example.com/gpuwarden --set image.tag=test
  --set scan.image.repository=registry.example.com/gpuwarden-scanner --set scan.image.tag=test)
everything=(--set agent.enabled=true --set serviceMonitor.enabled=true --set prometheusRule.enabled=true
  --set grafanaDashboard.enabled=true)
digest="sha256:$(printf 'a%.0s' {1..64})"

template() { # chart, output folder, helm arguments
  local from="$1" to="$2"
  shift 2
  mkdir -p "$to"
  "$helm" template gpuwarden "$from" --namespace gpuwarden-test --kube-version 1.33.0 "$@" >"$to/all.yaml"
}

render() { # scenario, helm arguments
  local name="$1"
  shift
  "$helm" lint "$chart" --strict --quiet "$@"
  template "$chart" "$work/render/$name" "$@"
}

echo "== lint and render"
render default "${images[@]}"
render everything "${images[@]}" "${everything[@]}"
render agent-hostpid "${images[@]}" --set agent.enabled=true --set agent.hostPID=true
render owncpu-hostpid "${images[@]}" --set agent.enabled=true --set agent.hostPID=true --set agent.resources.limits.cpu=250m
want_cpu=250m
render apparmor-hostpid "${images[@]}" --set agent.enabled=true --set agent.hostPID=true --set agent.appArmorUnconfined=true
render nonodes-agent "${images[@]}" --set agent.enabled=true --set agent.nodeAccess=false
render nonodes-hostpid "${images[@]}" --set agent.enabled=true --set agent.hostPID=true --set agent.nodeAccess=false
render nonodes-apparmor-hostpid "${images[@]}" --set agent.enabled=true --set agent.hostPID=true --set agent.nodeAccess=false --set agent.appArmorUnconfined=true
render openshift "${images[@]}" "${everything[@]}" --set platform=openshift
# lint takes no --api-versions.
template "$chart" "$work/render/openshift-auto" "${images[@]}" --api-versions security.openshift.io/v1
render openshift-hostpid "${images[@]}" --set platform=openshift --set agent.enabled=true --set agent.hostPID=true
render digest "${images[@]}" --set agent.enabled=true --set "image.digest=$digest" --set "scan.image.digest=$digest"
render agent-only --set image.repository=registry.example.com/gpuwarden --set image.tag=test \
  --set scan.enabled=false --set agent.enabled=true

want() { grep -q -e "$2" "$work/render/$1/all.yaml" || { echo "$1: no line matches $2"; exit 1; }; }
lacks() { ! grep -q -e "$2" "$work/render/$1/all.yaml" || { echo "$1: a line matches $2"; exit 1; }; }
want owncpu-hostpid "cpu: $want_cpu"
want agent-only 'cpu: 100m'
want digest "image: \"registry.example.com/gpuwarden@$digest\""
want digest "image: \"registry.example.com/gpuwarden-scanner@$digest\""
lacks digest 'gpuwarden:test'
want default 'image: "registry.example.com/gpuwarden:test"'
want default 'fsGroup: 65532'
want default 'kubernetes.io/metadata.name: "monitoring"'
lacks default '--platform'
lacks default '^kind: DaemonSet'
lacks default '^kind: ConfigMap'
want everything 'grafana_dashboard: "1"'
for s in openshift openshift-auto openshift-hostpid; do
  want "$s" '--platform=openshift'
  want "$s" 'openshift-user-workload-monitoring'
  lacks "$s" 'fsGroup'
  lacks "$s" 'SecurityContextConstraints$'
done
lacks agent-only '^kind: CronJob'
lacks nonodes-agent 'resources: \["nodes"\]'
want agent-only 'resources: \["nodes"\]'
# What an admin reads after an install names the same right. helm template leaves
# the notes out, so a copy of the chart renders them as an object.
cp -R "$chart" "$work/noteschart"
{
  echo '{{ define "notes" }}'
  cat "$chart/templates/NOTES.txt"
  printf '{{ end }}\nkind: ConfigMap\napiVersion: v1\nmetadata: {name: notes}\ndata: {notes: {{ include "notes" . | quote }}}\n'
} >"$work/noteschart/templates/notes.yaml"
template "$work/noteschart" "$work/render-notes/on" "${images[@]}" --set agent.enabled=true
template "$work/noteschart" "$work/render-notes/off" "${images[@]}" --set agent.enabled=true --set agent.nodeAccess=false
grep -q 'get any Node by name' "$work/render-notes/on/all.yaml" || { echo "the notes do not name node access"; exit 1; }
grep -q 'Its token can get' "$work/render-notes/off/all.yaml" || { echo "no notes for the agent"; exit 1; }
! grep -q 'any Node' "$work/render-notes/off/all.yaml" || { echo "the notes name node access when it is off"; exit 1; }
# nodeAccess (on by default) and appArmorUnconfined are separate: all four ways.
for s in agent-hostpid:yes:no nonodes-hostpid:no:no apparmor-hostpid:yes:yes nonodes-apparmor-hostpid:no:yes; do
  IFS=: read -r name nodes apparmor <<<"$s"
  want "$name" 'cpu: 500m'
  if [ "$nodes" = yes ]; then want "$name" 'resources: \["nodes"\]'; else lacks "$name" 'resources: \["nodes"\]'; fi
  if [ "$apparmor" = yes ]; then want "$name" 'appArmorProfile:'; else lacks "$name" 'appArmorProfile:'; fi
done
# `helm upgrade --reuse-values` from a chart without the dashboard keeps the old
# values, so the new keys are not there.
template "$chart" "$work/old-values" "${images[@]}" --set grafanaDashboard=null
! grep -q '^kind: ConfigMap' "$work/old-values/all.yaml" || { echo "old values: a ConfigMap"; exit 1; }
template "$chart" "$work/old-labels" "${images[@]}" --set grafanaDashboard.enabled=true --set grafanaDashboard.labels=null
grep -q 'grafana_dashboard: "1"' "$work/old-labels/all.yaml" || { echo "no dashboard labels: the default is missing"; exit 1; }

# Extra arguments stay single list items, whatever they hold.
# shellcheck disable=SC2016  # the literal text is the point
template "$chart" "$work/args" "${images[@]}" --set-json 'scan.extraArgs=["--profile=k3s","a b; $(id)"]'
# shellcheck disable=SC2016
grep -qF -e '- "a b; $(id)"' "$work/args/all.yaml" || { echo "extraArgs: not passed as one item"; exit 1; }

echo "== values that must fail"
refuse() { # expected message, helm arguments
  local message="$1" out
  shift
  if out="$("$helm" template gpuwarden "$chart" "$@" 2>&1)"; then
    echo "rendered, but should fail: $*"
    exit 1
  fi
  grep -q -e "$message" <<<"$out" || { echo "wrong error for $*: $out"; exit 1; }
}
refuse 'image.repository is required'
refuse 'scan.image.repository is required' --set image.repository=r/g --set image.tag=t
refuse 'set image.digest or image.tag' "${images[@]}" --set image.tag=
refuse 'set scan.image.digest or scan.image.tag' "${images[@]}" --set scan.image.tag=
refuse 'typo' "${images[@]}" --set typo=1
refuse 'privileged' "${images[@]}" --set agent.privileged=true
refuse 'enabled' "${images[@]}" --set-string agent.enabled=yes
refuse 'extraArgs' "${images[@]}" --set 'scan.extraArgs=--fail-on=low'
refuse 'digest' "${images[@]}" --set image.digest=latest
refuse 'platform' "${images[@]}" --set platform=eks
refuse 'limits' "${images[@]}" --set scan.resources.limits=null
refuse 'need scan.enabled' "${images[@]}" --set scan.enabled=false --set serviceMonitor.enabled=true
refuse 'need scan.enabled' "${images[@]}" --set scan.enabled=false --set prometheusRule.enabled=true
refuse 'labels' "${images[@]}" --set grafanaDashboard.labels.x=1
refuse 'needs agent.enabled' "${images[@]}" --set agent.hostPID=true
refuse 'needs agent.hostPID' "${images[@]}" --set agent.enabled=true --set agent.appArmorUnconfined=true

echo "== kubeconform"
# Pinned commits of the schema repositories.
k8s_schemas=https://raw.githubusercontent.com/yannh/kubernetes-json-schema/d1c4696e4196b30341bd6831f1eaead0585ce936
crd_schemas=https://raw.githubusercontent.com/datreeio/CRDs-catalog/949aa8790a8382b195262b7b0655f7c91989fb62
# A download that failed is tried again, up to six times in all, with longer
# waits, because the host can refuse for a minute or more. What did download
# stays in the cache. Anything else fails at once, also next to a
# download that failed.
mkdir "$work/schemas"
for try in 1 2 3 4 5 6; do
  status=0
  "$kubeconform" -strict -summary -cache "$work/schemas" -kubernetes-version 1.33.0 \
    -schema-location "$k8s_schemas/{{.NormalizedKubernetesVersion}}-standalone{{.StrictSuffix}}/{{.ResourceKind}}{{.KindSuffix}}.json" \
    -schema-location "$crd_schemas/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json" \
    "$work"/render/*/all.yaml >"$work/kubeconform.txt" || status=$?
  cat "$work/kubeconform.txt"
  [ "$status" -ne 0 ] || break
  [ "$try" -lt 6 ] && grep -q 'failed downloading schema' "$work/kubeconform.txt" &&
    grep -q 'Invalid: 0,' "$work/kubeconform.txt" &&
    ! grep 'failed validation' "$work/kubeconform.txt" | grep -qv 'failed downloading schema' ||
    exit "$status"
  echo "a schema download failed, trying again"
  sleep "$((try * 15))"
done
grep -q 'Skipped: 0$' "$work/kubeconform.txt" || { echo "kubeconform skipped objects"; exit 1; }

echo "== rendered objects"
GPUWARDEN_CHART_RENDERED="$work/render" go test -count=1 ./test/chart/

echo "== the checks can fail"
broken() { # expected message, file in the chart, sed script
  local message="$1" file="$2" script="$3" out
  rm -rf "$work/broken"
  cp -R "$chart" "$work/broken"
  sed "$script" "$chart/$file" >"$work/broken/$file"
  template "$work/broken" "$work/broken-render/x" "${images[@]}"
  if out="$(GPUWARDEN_CHART_RENDERED="$work/broken-render" go test -count=1 -run '^TestRenderedGrantsNoWrite$' ./test/chart/ 2>&1)"; then
    echo "a broken chart passed: $file $script"
    exit 1
  fi
  grep -q -e "$message" <<<"$out" || { echo "wrong failure for $file $script: $out"; exit 1; }
  echo "caught: $message"
}
broken 'verb "delete" is not read only' files/scanner-rules.yaml 's/verbs: \["get", "list"\]/verbs: ["get", "list", "delete"]/'
broken 'wildcard in resources' files/scanner-rules.yaml 's/resources: \["runtimeclasses"\]/resources: ["*"]/'
broken 'grants Secrets' files/scanner-rules.yaml 's/- configmaps/- secrets/'
broken 'binds ClusterRole/cluster-admin' templates/scan-rbac.yaml '/^roleRef:/,/^subjects:/s/name: .*clusterName.*/name: cluster-admin/'

echo "== GPUWarden on its own chart"
# GPW-017: the scan and the agent call the API, so they mount a token. The
# other three are what agent.hostPID asks for. docs/INTEGRATIONS.md says so.
go build -o "$work/gpuwarden" ./cmd/gpuwarden
for dir in "$work"/render/*; do
  name="$(basename "$dir")"
  platform=kubernetes
  case "$name" in openshift*) platform=openshift ;; esac
  status=0
  "$work/gpuwarden" scan --dir "$dir" --platform "$platform" --fail-on low --allow-skipped \
    --json "$work/scan-$name.json" >"$work/scan-$name.txt" || status=$?
  [ "$status" -le 1 ] || { cat "$work/scan-$name.txt"; exit 1; }
  echo "-- $name"
  cat "$work/scan-$name.txt"
  expected=GPW-017
  case "$name" in *hostpid) expected="GPW-002 GPW-005 GPW-012 GPW-017" ;; esac
  got="$(jq -r '[.findings[].ruleId] | unique | join(" ")' "$work/scan-$name.json")"
  [ "$got" = "$expected" ] || { echo "$name: findings $got, expected $expected"; exit 1; }
done
echo "chart tests passed"
