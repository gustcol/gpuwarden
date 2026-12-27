#!/usr/bin/env bash
# Makes a past for user-a out of the Jobs of the clean recording: a copy for
# each of the 15 days before, with the times moved back and new names and uids.
# It is recorded in the lab with the dates moved. It is not a real history.
set -euo pipefail
in=recordings/clean
out=history
mkdir -p "$out"

# shellcheck disable=SC2016
move='def move($d): walk(if type == "string" and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z$") then
    capture("^(?<t>[^.Z]+)(?<f>[.0-9]*)Z$") as $c
    | ((($c.t + "Z") | fromdateiso8601) - $d * 86400 | todateiso8601 | rtrimstr("Z")) + $c.f + "Z"
  else . end);
  def tag($d): if . == null then . else . + "-d\($d)" end;'
mine='.objectRef.resource == "jobs" and .user.username == "user-a"'

for d in $(seq 15 -1 1); do
  jq -c --argjson d "$d" "$move select($mine) | move(\$d) | .auditID |= tag(\$d)
    | .objectRef.name |= tag(\$d) | .responseObject.metadata.name |= tag(\$d)
    | .responseObject.metadata.uid |= tag(\$d)" "$in/audit.jsonl"
done >"$out/audit.jsonl"
for d in $(seq 15 -1 1); do
  jq -c --argjson d "$d" "$move .items[] | select(.kind == \"Job\") | move(\$d)
    | .metadata.name |= tag(\$d) | .metadata.uid |= tag(\$d)" "$in/objects.json"
done | jq -s '{apiVersion: "v1", kind: "List", items: .}' >"$out/objects.json"
