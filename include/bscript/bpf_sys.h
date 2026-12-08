#ifndef BSCRIPT_BPF_SYS_H
#define BSCRIPT_BPF_SYS_H

#include <linux/bpf.h>

/*
 * Thin wrappers around the bpf() syscall.
 *
 * Kept apart from kernel.h so user-space code that only touches maps (the map
 * printer, for example) does not have to link the program loader, the attach
 * paths and the BTF reader.
 */

/* Calls bpf(cmd, attr); returns the syscall result or -errno. */
int bpf_syscall(enum bpf_cmd cmd, union bpf_attr *attr);

/* Casts a user pointer to the u64 the attribute unions carry. */
unsigned long bpf_ptr_to_u64(const void *ptr);

int bpf_prog_load(enum bpf_prog_type type, const struct bpf_insn *insns,
                  int insn_cnt);
int bpf_map_create(enum bpf_map_type type, int key_sz, int val_sz, int entries);
int bpf_map_lookup(int fd, void *key, void *val);
int bpf_map_next(int fd, void *key, void *next_key);

/*
 * Runs a loaded program once through BPF_PROG_TEST_RUN. This is how BEGIN and
 * END run: they have no kernel event to attach to, so user space executes them
 * directly. Returns 0, or -errno from the kernel.
 */
int bpf_prog_test_run(int fd);

#endif
