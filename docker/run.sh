#!/usr/bin/env bash
#
# Run bscript's Linux build environment inside Docker.
#
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
IMAGE=${IMAGE:-bscript-dev:local}
DOCKERFILE="$ROOT_DIR/docker/Dockerfile"

TRACE=0
BUILD=1

usage() {
  cat <<'EOF'
Usage: docker/run.sh [options] [command [args...]]

  ./docker/run.sh                       interactive shell
  ./docker/run.sh make                  build build/bscript
  ./docker/run.sh make test             run unit tests
  ./docker/run.sh make check            clang-format + cppcheck
  ./docker/run.sh --trace sudo ./build/bscript examples/tracepoint/mmap.bs
  ./docker/run.sh --no-build make test  skip the image build

Options:
  --trace     privileged mode with tracefs, BTF and /lib/modules mounted
              (Linux hosts only)
  --no-build  reuse the existing image
  -h, --help  show this help

Environment:
  IMAGE       image tag to build and run (default: bscript-dev:local)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --trace) TRACE=1 ;;
    --no-build) BUILD=0 ;;
    -h | --help)
      usage
      exit 0
      ;;
    --)
      shift
      break
      ;;
    *)
      break
      ;;
  esac
  shift
done

if ! command -v docker >/dev/null 2>&1; then
  echo "error: docker command not found" >&2
  exit 1
fi

if [[ $BUILD -eq 1 ]]; then
  docker build -f "$DOCKERFILE" -t "$IMAGE" "$ROOT_DIR"
fi

DOCKER_ARGS=(--rm -v "$ROOT_DIR:/work" -w /work)
if [[ -t 0 && -t 1 ]]; then
  DOCKER_ARGS+=(-it)
fi

if [[ $TRACE -eq 1 ]]; then
  # Loading eBPF programs needs the host kernel's tracefs, BTF and symbols.
  if [[ "$(uname -s)" != "Linux" ]]; then
    echo "error: --trace needs a Linux host (current: $(uname -s))" >&2
    exit 1
  fi
  for path in /sys/kernel/debug /sys/kernel/btf /sys/fs/bpf; do
    if [[ ! -e "$path" ]]; then
      echo "error: host is missing $path; mount tracefs/debugfs and make sure the kernel provides BTF" >&2
      exit 1
    fi
  done
  DOCKER_ARGS+=(
    --privileged
    --pid=host
    --ulimit memlock=-1
    -v /sys/kernel/debug:/sys/kernel/debug
    -v /sys/kernel/btf:/sys/kernel/btf:ro
    -v /sys/fs/bpf:/sys/fs/bpf
    -v /lib/modules:/lib/modules:ro
  )
fi

if [[ $# -eq 0 ]]; then
  set -- bash
fi

exec docker run "${DOCKER_ARGS[@]}" "$IMAGE" "$@"
