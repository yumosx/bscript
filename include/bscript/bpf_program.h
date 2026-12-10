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

/*
 * The buffer grows on demand: unrolled code such as a byte-wise strcmp() has no
 * fixed size, so a fixed array would either overflow or force the compiler to
 * shorten what the script asked for. The kernel still caps the program it
 * accepts, at BPF_MAXINSNS for an unprivileged loader and at one million
 * instructions for a privileged one; bscript loads as root, so the larger
 * limit applies and `ebpf_emit` stops there.
 */
#define BPF_MAX_PROG_INSNS 1000000

typedef struct ebpf_t {
  char *name;            /* borrowed from the probe, never freed here */
  struct bpf_insn *prog; /* heap buffer, grown by ebpf_emit */
  struct bpf_insn *ip;   /* next free slot; ip - prog is the count */
  size_t capacity;       /* instructions prog can hold */
} ebpf_t;

extern ebpf_t *ebpf_new(void);
extern void ebpf_destroy(ebpf_t *code);
extern void ebpf_emit(ebpf_t *code, struct bpf_insn insn);
extern void ebpf_emit_mapld(ebpf_t *e, int reg, int fd);

/* Instructions emitted so far. */
static inline size_t ebpf_count(const ebpf_t *code) {
  return (size_t)(code->ip - code->prog);
}

#endif
