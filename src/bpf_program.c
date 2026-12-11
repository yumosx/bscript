#include "bpf_program.h"

#include <assert.h>
#include <stdlib.h>

#include "insn.h"
#include "log.h"
#include "memory.h"

/*
 * The initial capacity covers a small probe without reallocation; growth then
 * doubles. `ip` is re-seated after every growth, because it points into the
 * buffer that xreallocarray() may move.
 */
#define EBPF_INITIAL_CAPACITY 64

ebpf_t *ebpf_new(void) {
  ebpf_t *code = xcalloc(1, sizeof(*code));

  code->capacity = EBPF_INITIAL_CAPACITY;
  code->prog = xreallocarray(NULL, code->capacity, sizeof(*code->prog));
  code->ip = code->prog;
  return code;
}

void ebpf_destroy(ebpf_t *code) {
  if (!code)
    return;

  free(code->prog);
  free(code);
}

void ebpf_emit(ebpf_t *code, struct bpf_insn insn) {
  size_t count;

  assert(code != NULL);

  count = ebpf_count(code);

  if (count == code->capacity) {
    if (code->capacity >= BPF_MAX_PROG_INSNS)
      fatal("program needs more than %d instructions\n", BPF_MAX_PROG_INSNS);

    code->capacity *= 2;
    if (code->capacity > BPF_MAX_PROG_INSNS)
      code->capacity = BPF_MAX_PROG_INSNS;
    code->prog = xreallocarray(code->prog, code->capacity, sizeof(*code->prog));
    code->ip = code->prog + count;
  }

  *code->ip++ = insn;
}

void ebpf_emit_mapld(ebpf_t *e, int reg, int fd) {
  ebpf_emit(e, INSN(BPF_LD | BPF_DW | BPF_IMM, reg, BPF_PSEUDO_MAP_FD, 0, fd));
  ebpf_emit(e, INSN(0, 0, 0, 0, 0));
}
