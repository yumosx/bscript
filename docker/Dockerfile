# syntax=docker/dockerfile:1
#
# Linux build/test environment for bscript.
#
# From the repository root:
#   docker build -f docker/Dockerfile -t bscript-dev:local .
#   docker run --rm -it -v "$PWD:/work" -w /work bscript-dev:local make test
#
# The image carries the toolchain used by the four jobs in
# .github/workflows/ci.yml:
#   * gcc / clang / make   -> make all, make test (CI runs both compilers)
#   * clang-format         -> make fmt, make check
#   * cppcheck             -> make check
#   * valgrind             -> the memory-check job
#   * linux-libc-dev       -> <linux/bpf.h>, <linux/btf.h> and
#                             <linux/perf_event.h> included by the sources
# bscript issues bpf() syscalls itself and does not link libbpf/libelf; those
# libraries are installed only to make debugging and future work easier.
#
# The clang-format version changes the result of the format check: the current
# code passes clang-format 19 and 20 but fails 18 (different spacing inside
# designated initializers), so the image installs LLVM 20 instead of the 18
# shipped by the distribution. Override with --build-arg LLVM_VERSION.

FROM ubuntu:24.04

SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

ARG DEBIAN_FRONTEND=noninteractive
ARG LLVM_VERSION=20

ENV LANG=C.UTF-8 \
    LC_ALL=C.UTF-8

# Base toolchain for building, testing, static analysis and leak checking,
# plus the kernel uapi headers.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential \
      gcc \
      make \
      pkg-config \
      cppcheck \
      valgrind \
      gdb \
      git \
      ca-certificates \
      wget \
      gnupg \
      linux-libc-dev \
      libbpf-dev \
      libelf-dev \
      zlib1g-dev \
      less \
      vim-tiny \
      file \
      procps \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/*

# LLVM upstream repository: gives clang and clang-format at a pinned version.
RUN set -eux; \
    install -d -m 0755 /etc/apt/trusted.gpg.d; \
    wget -qO- https://apt.llvm.org/llvm-snapshot.gpg.key \
      > /etc/apt/trusted.gpg.d/apt.llvm.org.asc; \
    echo "deb http://apt.llvm.org/noble/ llvm-toolchain-noble-${LLVM_VERSION} main" \
      > /etc/apt/sources.list.d/llvm.list; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
      clang-${LLVM_VERSION} \
      clang-format-${LLVM_VERSION}; \
    ln -sf "/usr/bin/clang-${LLVM_VERSION}" /usr/local/bin/clang; \
    ln -sf "/usr/bin/clang-format-${LLVM_VERSION}" /usr/local/bin/clang-format; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/*

# The repository is bind-mounted into the container, so its owner may not match
# the user inside the container.
RUN git config --system --add safe.directory '*'

WORKDIR /work

CMD ["bash"]
