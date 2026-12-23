#!/usr/bin/env bash
# Tests deploy/gcm inside a container that has GCM installed from its source.
# It needs docker, git and go. GCM is fetched at the commit below, or taken
# from the checkout in GCM_SRC. The tests run without a network.
set -euo pipefail
cd "$(dirname "$0")/.."

commit=c8c45884bc7b7d4ad120bd6ce42a1c3f07e6b261
image="gpuwarden-gcm-test:${commit:0:7}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

if ! docker image inspect "$image" >/dev/null 2>&1; then
  src="${GCM_SRC:-}"
  if [ -z "$src" ]; then
    src="$work/clone"
    git clone -q https://github.com/facebookresearch/gcm.git "$src"
  fi
  mkdir "$work/image"
  git -C "$src" archive --prefix=gcm/ "$commit" | tar -x -C "$work/image"
  # GCM's locked requirements, then GCM itself. Its pyproject.toml alone takes
  # a newer OpenTelemetry that GCM does not import.
  printf '%s\n' 'FROM python:3.12-slim' 'COPY gcm /opt/gcm-src' \
    'RUN pip install --no-cache-dir -r /opt/gcm-src/requirements.txt' \
    'RUN pip install --no-cache-dir --no-deps /opt/gcm-src' \
    'RUN pip install --no-cache-dir pytest ty' >"$work/image/Dockerfile"
  docker build -t "$image" "$work/image"
fi

mkdir "$work/bin"
CGO_ENABLED=0 GOOS=linux go build -o "$work/bin/gpuwarden" ./cmd/gpuwarden
chmod 755 "$work" "$work/bin"

docker run --rm --network none --cpus 2 --memory 2g --pids-limit 512 \
  -e GPUWARDEN_BIN=/opt/bin/gpuwarden -e PYTHONDONTWRITEBYTECODE=1 -e PYTEST_ARGS \
  -v "$work/bin:/opt/bin:ro" -v "$PWD/deploy/gcm:/opt/check:ro" -w /opt/check \
  "$image" sh -c 'ty check --python /usr/local/bin/python3 . && python -m pytest -q -p no:cacheprovider ${PYTEST_ARGS:-} .'
