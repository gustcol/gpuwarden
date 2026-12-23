#!/usr/bin/env bash
# Tests deploy/gcm inside a container that has GCM installed from its source.
# It needs docker, git and go. GCM is fetched at the commit below, or taken
# from the checkout in GCM_SRC. The tests run without a network.
set -euo pipefail
cd "$(dirname "$0")/.."

commit=c8c45884bc7b7d4ad120bd6ce42a1c3f07e6b261
python=python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
locked=deploy/gcm/test-requirements.txt
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Every package is installed from a hash, and nothing is built in an
# environment that pip would fill on its own.
pip='pip install --no-cache-dir --require-hashes --no-build-isolation'
printf '%s\n' "FROM $python" 'COPY test-requirements.txt /opt/' 'COPY gcm /opt/gcm-src' \
  "RUN $pip -r /opt/test-requirements.txt" \
  "RUN $pip -r /opt/gcm-src/requirements.txt" \
  'RUN pip install --no-cache-dir --no-deps --no-build-isolation /opt/gcm-src' >"$work/Dockerfile"
# A change to anything above gives the image another name.
image="gpuwarden-gcm-test:$(cat "$work/Dockerfile" "$locked" | sha256sum | cut -c1-16)"

if ! docker image inspect "$image" >/dev/null 2>&1; then
  src="${GCM_SRC:-}"
  if [ -z "$src" ]; then
    src="$work/clone"
    git clone -q https://github.com/facebookresearch/gcm.git "$src"
  fi
  mkdir "$work/image"
  git -C "$src" archive --prefix=gcm/ "$commit" | tar -x -C "$work/image"
  cp "$work/Dockerfile" "$locked" "$work/image/"
  docker build -t "$image" "$work/image"
fi

mkdir "$work/bin"
CGO_ENABLED=0 GOOS=linux go build -o "$work/bin/gpuwarden" ./cmd/gpuwarden
chmod 755 "$work" "$work/bin"

docker run --rm --network none --cpus 2 --memory 2g --pids-limit 512 \
  -e GPUWARDEN_BIN=/opt/bin/gpuwarden -e PYTHONDONTWRITEBYTECODE=1 -e PYTEST_ARGS \
  -v "$work/bin:/opt/bin:ro" -v "$PWD/deploy/gcm:/opt/check:ro" -w /opt/check \
  "$image" sh -c 'ty check --python /usr/local/bin/python3 . && python -m pytest -q -p no:cacheprovider ${PYTEST_ARGS:-} .'
