#ifndef BSCRIPT_BPF_PROGRAM_H
#define BSCRIPT_BPF_PROGRAM_H

#include <linux/bpf.h>
#include <stddef.h>
#include <sys/types.h>

/*
 * eBPF program buffer plus the emission helpers built on `insn.h`.
 *
 * The buffer holds the instruction stream only. Stack layout, symbol binding
 * and perf-event wiring belong to the compiler backend, which is being
 * redesigned; add those fields back together with the new pipeline.
 */
typedef struct ebpf_t {
  char *name;
  struct bpf_insn *ip;
  struct bpf_insn prog[BPF_MAXINSNS];
} ebpf_t;

extern ebpf_t *ebpf_new();
extern void ebpf_emit(ebpf_t *code, struct bpf_insn insn);
extern void ebpf_emit_at(struct bpf_insn *at, struct bpf_insn insn);
extern void ebpf_emit_mapld(ebpf_t *e, int reg, int fd);
extern void ebpf_value_copy(ebpf_t *code, ssize_t to, ssize_t from,
                            size_t size);
extern void ebpf_emit_map_look(ebpf_t *code, int fd, ssize_t kaddr);
extern void ebpf_emit_map_update(ebpf_t *code, int fd, ssize_t kaddr,
                                 ssize_t vaddr);
extern void ebpf_emit_read(ebpf_t *code, ssize_t to, int from, size_t size);
extern void ebpf_emit_read_str(ebpf_t *code, ssize_t to, int from, size_t size);
#endif
