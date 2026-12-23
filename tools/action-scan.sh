#!/usr/bin/env bash
# The scan step of action.yml. It builds GPUWarden from the action's own
# checkout, scans INPUT_DIRECTORY and writes SARIF outside the workspace, so a
# file committed to the repository can never be taken for the result.
# Inputs arrive in the environment and are only ever used as quoted values.
set -euo pipefail

: "${GITHUB_ACTION_PATH:?}" "${RUNNER_TEMP:?}" "${GITHUB_OUTPUT:?}"
directory="${INPUT_DIRECTORY:-}"
fail_on="${INPUT_FAIL_ON:-high}"

if [ -z "$directory" ]; then
  echo "error: set the directory input to the folder that holds your manifests" >&2
  exit 2
fi
if ! command -v go >/dev/null; then
  echo "error: this action needs Go on the runner (GitHub hosted runners have it)" >&2
  exit 2
fi

out="$(mktemp -d "$RUNNER_TEMP/gpuwarden.XXXXXX")"
sarif="$out/gpuwarden.sarif"

# The settings hold for this build only, so the rest of the job keeps its own Go.
# A newer toolchain than the runner's, if go.mod asks for one, is downloaded by
# Go and verified against the checksum database.
(cd "$GITHUB_ACTION_PATH" && env -u GOOS -u GOARCH GOTOOLCHAIN=auto GOSUMDB=sum.golang.org \
  GOWORK=off CGO_ENABLED=0 GOFLAGS="-mod=readonly -buildvcs=false" \
  go build -trimpath -o "$out/gpuwarden" ./cmd/gpuwarden)

# Names in manifests reach the log. Stop the runner from reading them as
# workflow commands.
fence="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
echo "::stop-commands::$fence"
status=0
"$out/gpuwarden" scan --dir "$directory" --include-system --fail-on "$fail_on" --sarif "$sarif" 2>&1 || status=$?
echo
echo "::$fence::"

complete=false
results=0
if [ -f "$sarif" ]; then
  complete="$(jq -r '.runs[0].invocations[0].executionSuccessful' "$sarif")"
  results="$(jq -r '.runs[0].results | length' "$sarif")"
else
  sarif=""
fi
{
  echo "sarif-file=$sarif"
  echo "complete=$complete"
  echo "results=$results"
  echo "exit-code=$status"
} >>"$GITHUB_OUTPUT"
exit "$status"
