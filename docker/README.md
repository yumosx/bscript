# Docker environment

bscript builds and runs on Linux only: the sources include kernel uapi headers
(`<linux/bpf.h>`, `<linux/btf.h>`, `<linux/perf_event.h>`) and the runtime reads
tracefs (`/sys/kernel/debug/tracing`) and kernel BTF (`/sys/kernel/btf/vmlinux`).
The `docker/` directory provides a reproducible Linux environment, so macOS and
Windows hosts can build, run the unit tests and run the static checks.

## Files

| File | Purpose |
| --- | --- |
| `Dockerfile` | Ubuntu 24.04 + gcc / clang 20 / clang-format 20 / cppcheck / valgrind / kernel uapi headers |
| `docker-compose.yml` | `dev` service for build and test; `trace` service (profile) additionally mounts tracefs and BTF to load eBPF programs |
| `run.sh` | Wrapper that builds the image and runs a command in the repository directory |
| `../.dockerignore` | Keeps `build/`, `.git/` and similar paths out of the build context |

## Quick start

Pick one of the three options. All of them use the repository root as the working
directory, and build artifacts land in `build/` on the host.

```shell
# 1. Wrapper script (recommended)
./docker/run.sh                       # interactive shell
./docker/run.sh make                  # build build/bscript
./docker/run.sh make test             # run unit tests
./docker/run.sh make check            # clang-format + cppcheck
./docker/run.sh --no-build make fmt   # skip the image build

# 2. Docker Compose
docker compose -f docker/docker-compose.yml run --rm dev bash
docker compose -f docker/docker-compose.yml run --rm dev make test
docker compose -f docker/docker-compose.yml down

# 3. Plain docker run
docker build -f docker/Dockerfile -t bscript-dev:local .
docker run --rm -it -v "$PWD:/work" -w /work bscript-dev:local make test
```

`build/` is listed in `.gitignore`. Files created by root inside the container are
owned by root on a Linux host; remove them with `sudo` or `make clean`.

## Running tracer programs (Linux hosts only)

eBPF programs execute in the host kernel; the container only packages the user
space process. The `trace` service starts with `--privileged` and `--pid=host`
and mounts tracefs, BTF and `/lib/modules`:

```shell
# checks on the host
test -r /sys/kernel/debug/tracing/events/syscalls/sys_enter_execve/format
test -r /sys/kernel/btf/vmlinux

./docker/run.sh --trace sudo ./build/bscript examples/tracepoint/mmap.bs
# or
docker compose -f docker/docker-compose.yml --profile trace run --rm trace bash
```

Docker Desktop on macOS and Windows runs its own Linux VM, not the host kernel, so
those hosts can only build and run unit tests; `--trace` exits with an error there.

## Tools and their CI counterparts

The image covers all four jobs in `.github/workflows/ci.yml`:

| CI job | Tools in the image | Local command |
| --- | --- | --- |
| build-and-test (gcc / clang matrix) | gcc 13, clang 20, make | `make CC=gcc test`, `make CC=clang test` |
| code-style | clang-format 20 | `make check` |
| static-analysis | cppcheck | `make check` |
| memory-check | valgrind | `valgrind --leak-check=full --error-exitcode=1 build/tests/test_*` |

Pinned versions:

- **clang-format is LLVM 20, not the 18 shipped by Ubuntu 24.04.** The current
  code passes `--dry-run --Werror` with clang-format 19 and 20, but fails with 18
  on the spacing inside designated initializers (`{.name = ...}` versus
  `{ .name = ... }`). Change it with `--build-arg LLVM_VERSION=19`.
- gcc and cppcheck come from the distribution (as shipped with Ubuntu 24.04).

## Verification status

The following was executed on a fresh clone:

```shell
./docker/run.sh --no-build bash -lc 'make clean; make CC=gcc test; make clean; make CC=clang test'
```

- gcc and clang both build the project; no new warnings block the build.
- All unit tests pass (172 assertion-level PASS lines, 6 suites, 0 failures with
  the clang build).
- `valgrind --leak-check=full --error-exitcode=1` passes for every test binary.
- In `make check`, the clang-format step passes and the cppcheck step fails.

The cppcheck failure comes from the **existing code, not from the environment**:
any environment with cppcheck 2.x reports the same, and the static-analysis CI job
is equally red. It reports 9 `missingReturn`, 3 `uninitvar`, 1 `resourceLeak` and
1 `wrongPrintfScanfArgNum`, for example:

```text
src/builtins.c: error: Found an exit path from function with non-void return type that has missing return statement [missingReturn]
src/event_buffer.c: error: Uninitialized variable: evh->type [uninitvar]
src/kernel.c: error: Resource leak: fp [resourceLeak]
src/semantic.c: warning: uninitialized use ... probe->probe.traceid = id
```

To turn `make check` green, fix those findings first, or suppress them one by one
with `--suppress=`; the suppressions belong in the Makefile and CI, not only in the
container.
