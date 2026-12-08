#include "bpf_program.h"

#include <assert.h>

#include "insn.h"
#include "memory.h"

ebpf_t *ebpf_new() {
  ebpf_t *code = xcalloc(1, sizeof(*code));
  code->ip = code->prog;
  return code;
}

void ebpf_emit(ebpf_t *code, struct bpf_insn insn) {
  assert(code != NULL);
  *(code->ip)++ = insn;
}

void ebpf_emit_mapld(ebpf_t *e, int reg, int fd) {
  ebpf_emit(e, INSN(BPF_LD | BPF_DW | BPF_IMM, reg, BPF_PSEUDO_MAP_FD, 0, fd));
  ebpf_emit(e, INSN(0, 0, 0, 0, 0));
}
