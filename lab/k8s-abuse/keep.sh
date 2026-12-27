#!/usr/bin/env bash
# Copies the records of one phase from $WORK to recordings/<phase>, without
# what names the machine the lab ran on: the boot id, the addresses of the
# node network, and in the audit log and the objects everything but the two
# tenants.
set -euo pipefail
# shellcheck source=env.sh
. ./env.sh
phase="${1:-}"
case "$phase" in clean | cases) ;; *) die "usage: ./keep.sh clean|cases" ;; esac
in="$WORK/$phase"
out="recordings/$phase"
mkdir -p "$out"

subnet=$(docker network inspect kind --format '{{range .IPAM.Config}}{{.Subnet}} {{end}}' | tr ' ' '\n' | grep -v : | head -1)
prefix="${subnet%.*/24}."
[ "$prefix" != "$subnet." ] || die "the kind network is not a /24"
rename() { sed -e "s/${prefix//./\\.}/10.0.0./g" -e 's/"bootId":"[^"]*"/"bootId":"00000000-0000-4000-8000-000000000001"/g'; }

cat "$in"/agent-*.jsonl | rename >"$out/agent.jsonl"
rename <"$in/flows.jsonl" >"$out/flows.jsonl"
jq -c 'select(.verb == "create" and .stage == "ResponseComplete" and (.objectRef.subresource // "") == ""
    and (.objectRef.resource == "pods" or .objectRef.resource == "jobs")
    and (.objectRef.namespace // "" | startswith("tenant-")))
  | del(.userAgent, .user.extra, .annotations, .requestObject, .responseObject.metadata.managedFields)' \
  "$in/audit.log" | rename >"$out/audit.jsonl"
jq -c '.items |= map(select(.metadata.namespace | startswith("tenant-"))
  | del(.metadata.managedFields, .metadata.annotations, .status.hostIP, .status.hostIPs, .status.podIP,
        .status.podIPs, .status.containerStatuses, .status.conditions))' \
  "$in/objects.json" | rename >"$out/objects.json"
