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

void ebpf_emit_at(struct bpf_insn *at, struct bpf_insn insn) {
  assert(at != NULL);
  *at = insn;
}

void ebpf_emit_mapld(ebpf_t *e, int reg, int fd) {
  ebpf_emit(e, INSN(BPF_LD | BPF_DW | BPF_IMM, reg, BPF_PSEUDO_MAP_FD, 0, fd));
  ebpf_emit(e, INSN(0, 0, 0, 0, 0));
}

void ebpf_value_copy(ebpf_t *code, ssize_t to, ssize_t from, size_t size) {
  while (size >= 8) {
    ebpf_emit(code, LDXDW(BPF_REG_0, from, BPF_REG_10));
    ebpf_emit(code, STXDW(BPF_REG_10, to, BPF_REG_0));

    to += 8;
    from += 8;
    size -= 8;
  }

  if (size >= 4) {
    ebpf_emit(code, LDXW(BPF_REG_0, from, BPF_REG_10));
    ebpf_emit(code, STXW(BPF_REG_10, to, BPF_REG_0));
    to += 4;
    from += 4;
    size -= 4;
  }

  if (size >= 2) {
    ebpf_emit(code, LDXH(BPF_REG_0, from, BPF_REG_10));
    ebpf_emit(code, STXH(BPF_REG_10, to, BPF_REG_0));
    to += 2;
    from += 2;
    size -= 2;
  }

  if (size) {
    ebpf_emit(code, LDXB(BPF_REG_0, from, BPF_REG_10));
    ebpf_emit(code, STXB(BPF_REG_10, to, BPF_REG_0));
  }
}

void ebpf_emit_map_look(ebpf_t *code, int fd, ssize_t kaddr) {
  ebpf_emit_mapld(code, BPF_REG_1, fd);
  ebpf_emit(code, MOV(BPF_REG_2, BPF_REG_10));
  ebpf_emit(code, ALU_IMM(BPF_ADD, BPF_REG_2, kaddr));
  ebpf_emit(code, CALL(BPF_FUNC_map_lookup_elem));
}

void ebpf_emit_map_update(ebpf_t *code, int fd, ssize_t kaddr, ssize_t vaddr) {
  ebpf_emit_mapld(code, BPF_REG_1, fd);

  ebpf_emit(code, MOV(BPF_REG_2, BPF_REG_10));
  ebpf_emit(code, ALU_IMM(BPF_ADD, BPF_REG_2, kaddr));

  ebpf_emit(code, MOV(BPF_REG_3, BPF_REG_10));
  ebpf_emit(code, ALU_IMM(BPF_ADD, BPF_REG_3, vaddr));

  ebpf_emit(code, MOV_IMM(BPF_REG_4, 0));
  ebpf_emit(code, CALL(BPF_FUNC_map_update_elem));
}

void ebpf_emit_read(ebpf_t *code, ssize_t to, int from, size_t size) {
  ebpf_emit(code, MOV(BPF_REG_1, BPF_REG_10));
  ebpf_emit(code, ALU_IMM(BPF_ADD, BPF_REG_1, to));
  ebpf_emit(code, MOV_IMM(BPF_REG_2, size));
  ebpf_emit(code, MOV(BPF_REG_3, from));
  ebpf_emit(code, CALL(BPF_FUNC_probe_read));
}

void ebpf_emit_read_str(ebpf_t *code, ssize_t to, int from, size_t size) {
  ebpf_emit(code, MOV(BPF_REG_1, BPF_REG_10));
  ebpf_emit(code, ALU_IMM(BPF_ADD, BPF_REG_1, to));
  ebpf_emit(code, MOV_IMM(BPF_REG_2, size));
  ebpf_emit(code, MOV(BPF_REG_3, from));
  ebpf_emit(code, CALL(BPF_FUNC_probe_read_str));
}
