#include "bpf_sys.h"

#include <errno.h>
#include <linux/version.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "kernel.h" /* LOG_BUF_SIZE, bpf_log_buf */

/* The verifier log is large; one buffer is shared by every program load. */
#define LOG_BUF_SIZE 1 << 20
char bpf_log_buf[LOG_BUF_SIZE];

unsigned long bpf_ptr_to_u64(const void *ptr) {
  return (unsigned long)ptr;
}

int bpf_syscall(enum bpf_cmd cmd, union bpf_attr *attr) {
  int result = (int)syscall(__NR_bpf, cmd, attr, sizeof(*attr));

  if (result < 0)
    return -errno;
  return result;
}

int bpf_prog_load(enum bpf_prog_type type, const struct bpf_insn *insns,
                  int insn_cnt) {
  union bpf_attr attr = {
      .prog_type = type,
      .insns = bpf_ptr_to_u64(insns),
      .insn_cnt = insn_cnt,
      .license = bpf_ptr_to_u64("GPL"),
      .log_buf = bpf_ptr_to_u64(bpf_log_buf),
      .log_size = LOG_BUF_SIZE,
      .log_level = 1,
      .kern_version = LINUX_VERSION_CODE,
  };

  return bpf_syscall(BPF_PROG_LOAD, &attr);
}

int bpf_map_create(enum bpf_map_type type, int key_sz, int val_sz,
                   int entries) {
  union bpf_attr attr = {
      .map_type = type,
      .key_size = key_sz,
      .value_size = val_sz,
      .max_entries = entries,
  };

  return bpf_syscall(BPF_MAP_CREATE, &attr);
}

/* Generic map operation; the key or value pointer may be NULL when unused. */
static int bpf_map_op(enum bpf_cmd cmd, int fd, void *key, void *val,
                      int flags) {
  union bpf_attr attr = {
      .map_fd = fd,
      .key = bpf_ptr_to_u64(key),
      .value = bpf_ptr_to_u64(val),
      .flags = flags,
  };

  return bpf_syscall(cmd, &attr);
}

int bpf_map_lookup(int fd, void *key, void *val) {
  return bpf_map_op(BPF_MAP_LOOKUP_ELEM, fd, key, val, 0);
}

int bpf_map_next(int fd, void *key, void *next_key) {
  return bpf_map_op(BPF_MAP_GET_NEXT_KEY, fd, key, next_key, 0);
}

int bpf_prog_test_run(int fd) {
  /*
   * A raw tracepoint program reads its context, so the kernel wants one even
   * when nothing looks at it; two zero arguments is what a bare tracepoint
   * event looks like.
   */
  static unsigned long long context[2];
  union bpf_attr attr = {
      .test.prog_fd = fd,
      .test.ctx_in = bpf_ptr_to_u64(context),
      .test.ctx_size_in = sizeof(context),
  };

  return bpf_syscall(BPF_PROG_TEST_RUN, &attr);
}
