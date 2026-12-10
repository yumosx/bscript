#include <inttypes.h>
#include <stdio.h>

#include "ir.h"

/* Textual rendering of the IR, used by tests and by debugging. */

static const char *op_names[] = {
    [IR_LOAD_IMM] = "load_imm",
    [IR_MOV] = "mov",
    [IR_LOAD_CTX] = "load_ctx",
    [IR_LOAD_CTX_STR] = "load_ctx_str",
    [IR_STORE] = "store",
    [IR_STORE_IMM] = "store_imm",
    [IR_LOAD] = "load",
    [IR_LOAD_STR] = "load_str",
    [IR_PROBE_READ] = "probe_read",
    [IR_ALU] = "alu",
    [IR_CMP] = "cmp",
    [IR_STRCMP] = "strcmp",
    [IR_LABEL] = "label",
    [IR_JMP] = "jmp",
    [IR_JMP_FALSE] = "jmp_false",
    [IR_EXIT] = "exit",
    [IR_HELPER] = "helper",
    [IR_MAP_LOOKUP] = "map_lookup",
    [IR_MAP_UPDATE] = "map_update",
    [IR_EMIT] = "emit",
};

static void dump_value(FILE *stream, const ir_program *prog,
                       const ir_value *v) {
  size_t index = 0;
  size_t i;

  for (i = 0; i < prog->value_count; i++) {
    if (prog->values[i] == v) {
      index = i;
      break;
    }
  }

  if (!v) {
    fprintf(stream, "-");
    return;
  }

  switch (v->loc_kind) {
  case IR_LOC_IMM:
    fprintf(stream, "#%" PRId64, v->imm);
    break;
  case IR_LOC_REG:
    fprintf(stream, "v%zu:r%d", index, v->reg);
    break;
  case IR_LOC_STACK:
    fprintf(stream, "v%zu:[r10%d]", index, v->offset);
    break;
  default:
    fprintf(stream, "v%zu:?", index);
    break;
  }
}

void ir_dump(const ir_program *prog, FILE *stream) {
  size_t i;

  fprintf(stream, "probe %s stack=%d\n", prog->probe->probe.name,
          prog->stack_used);

  for (i = 0; i < prog->count; i++) {
    const ir_insn *insn = &prog->insns[i];

    fprintf(stream, "%3zu %-11s", i, op_names[insn->op]);

    if (insn->op == IR_LABEL || insn->op == IR_JMP) {
      fprintf(stream, "L%" PRId64, insn->imm);
    } else if (insn->op == IR_JMP_FALSE) {
      dump_value(stream, prog, insn->lhs);
      fprintf(stream, " L%" PRId64, insn->imm);
    } else if (insn->op == IR_LOAD_IMM) {
      dump_value(stream, prog, insn->dst);
      fprintf(stream, " %" PRId64, insn->imm);
    } else if (insn->op == IR_EXIT) {
      /* nothing */
    } else {
      if (insn->dst) {
        dump_value(stream, prog, insn->dst);
        fprintf(stream, " ");
      }
      if (insn->lhs) {
        dump_value(stream, prog, insn->lhs);
        fprintf(stream, " ");
      }
      if (insn->rhs) {
        dump_value(stream, prog, insn->rhs);
        fprintf(stream, " ");
      }
      if (insn->map)
        fprintf(stream, "map=%s ", insn->map->decl->name);
      if (insn->op == IR_HELPER || insn->op == IR_ALU || insn->op == IR_CMP ||
          insn->op == IR_LOAD_CTX)
        fprintf(stream, "imm=%" PRId64 " ", insn->imm);
      if (insn->size)
        fprintf(stream, "size=%u", insn->size);
    }

    fprintf(stream, "\n");
  }
}
