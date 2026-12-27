#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
TAG=$(sha256sum "$ROOT/tools/container/Dockerfile" | cut -c1-16)
IMAGE=${GATE_IMAGE:-ember-gate:$TAG}
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  docker build -t "$IMAGE" "$ROOT/tools/container"
fi
mkdir -p "$ROOT/.cache/cargo"
TTY=()
[[ -t 0 && -t 1 ]] && TTY=(-it)
JOBS=${GATE_JOBS:-4}
exec docker run --rm "${TTY[@]}" --cpus "$JOBS" --user "$(id -u):$(id -g)" \
  -e CARGO_HOME=/src/.cache/cargo -e CARGO_BUILD_JOBS="$JOBS" -e HOME=/tmp -e CI \
  -v "$ROOT:/src" -w /src "$IMAGE" "${@:-bash}"
