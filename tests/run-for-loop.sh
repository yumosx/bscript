#!/usr/bin/env bash
#
# Runs tests/scripts/for_loop.bs on a real kernel and compares its output.
#
# The for loop lowers to a bounded eBPF back edge, so the only way to prove it
# works is to let the kernel verifier accept the program and execute it. The
# script uses BEGIN blocks only, which bscript runs with BPF_PROG_TEST_RUN, so
# no tracefs or attach point is needed; a privileged container is enough.
#
# Usage:
#   tests/run-for-loop.sh            # build the image if needed, then run
#   tests/run-for-loop.sh --native   # run on the host (needs root/CAP_BPF)
#
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
IMAGE=${IMAGE:-bscript-dev:local}
CASE_SCRIPT=tests/scripts/for_loop.bs
EXPECTED=tests/scripts/for_loop.expected

MODE=docker
if [[ "${1:-}" == "--native" ]]; then
  MODE=native
  shift
fi

cd "$ROOT_DIR"

fail() {
  echo "for-loop check FAILED: $*" >&2
  exit 1
}

[[ -f $CASE_SCRIPT ]] || fail "missing $CASE_SCRIPT"
[[ -f $EXPECTED ]] || fail "missing $EXPECTED"

if [[ $MODE == native ]]; then
  make build/bscript >/dev/null
  # bpf_prog_load() needs CAP_BPF; re-exec through sudo when unavailable.
  if [[ $(id -u) -ne 0 ]]; then
    command -v sudo >/dev/null || fail "run as root or install sudo"
    RUN=(sudo ./build/bscript)
  else
    RUN=(./build/bscript)
  fi
  actual=$("${RUN[@]}" --load "$CASE_SCRIPT" 2>/dev/null) ||
    fail "bscript exited non-zero (verifier rejection or load error)"
else
  command -v docker >/dev/null || fail "docker not found; use --native"
  if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    docker build -f docker/Dockerfile -t "$IMAGE" "$ROOT_DIR" >/dev/null
  fi
  actual=$(docker run --rm --privileged -v "$ROOT_DIR:/work" -w /work \
    "$IMAGE" bash -lc "make build/bscript >/dev/null && ./build/bscript --load $CASE_SCRIPT" \
    2>/dev/null) ||
    fail "bscript exited non-zero (verifier rejection or load error)"
fi

if [[ $actual != "$(cat "$EXPECTED")" ]]; then
  echo "expected:" >&2
  cat "$EXPECTED" >&2
  echo "actual:" >&2
  printf '%s\n' "$actual" >&2
  fail "output does not match"
fi

echo "for-loop check passed:"
printf '%s\n' "$actual"
