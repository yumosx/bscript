#include <linux/bpf.h>
#include <stdlib.h>
#include <string.h>

#include "bpf_program.h"
#include "insn.h"
#include "ir.h"
#include "log.h"
#include "memory.h"

/*
 * IR -> struct bpf_insn[].
 *
 * Scalars move through R0 when their home is a stack slot, because eBPF ALU
 * operations cannot take a memory operand. Jump offsets are patched after the
 * whole stream is emitted.
 */

#define SCRATCH BPF_REG_0
#define CTX BPF_REG_9

typedef struct emitter {
  ebpf_t *code;
  const ir_program *prog;
  size_t *label_pos; /* label id -> instruction index */
  size_t label_cap;
  size_t *jump_at; /* IR index -> instruction index of the jump */
  size_t jump_count;
  size_t jump_cap;
} emitter;

static void jump_record(emitter *e, size_t ir_index, size_t insn_index) {
  if (e->jump_count == e->jump_cap) {
    e->jump_cap = e->jump_cap ? e->jump_cap * 2 : 16;
    e->jump_at =
        xreallocarray(e->jump_at, e->jump_cap * 2, sizeof(*e->jump_at));
  }

  e->jump_at[e->jump_count * 2] = ir_index;
  e->jump_at[e->jump_count * 2 + 1] = insn_index;
  e->jump_count++;
}

static void label_record(emitter *e, int label, size_t pos) {
  if ((size_t)label >= e->label_cap) {
    size_t new_cap = e->label_cap ? e->label_cap * 2 : 16;

    while ((size_t)label >= new_cap)
      new_cap *= 2;

    e->label_pos = xreallocarray(e->label_pos, new_cap, sizeof(*e->label_pos));
    memset(e->label_pos + e->label_cap, 0,
           (new_cap - e->label_cap) * sizeof(*e->label_pos));
    e->label_cap = new_cap;
  }

  e->label_pos[label] = pos;
}

static size_t instruction_count(const emitter *e) {
  return (size_t)(e->code->ip - e->code->prog);
}

/* Loads a scalar into `reg`, honouring its allocated location. */
static void load_reg(emitter *e, const ir_value *v, int reg) {
  if (!v)
    return;

  switch (v->loc_kind) {
  case IR_LOC_IMM:
    ebpf_emit(e->code, MOV_IMM(reg, v->imm));
    break;
  case IR_LOC_REG:
    if (v->reg != reg)
      ebpf_emit(e->code, MOV(reg, v->reg));
    break;
  case IR_LOC_STACK:
    ebpf_emit(e->code, LDXDW(reg, v->offset, BPF_REG_10));
    break;
  default:
    fatal("value has no allocated location\n");
  }
}

/* Stores `reg` into a scalar's home. */
static void store_reg(emitter *e, const ir_value *v, int reg) {
  switch (v->loc_kind) {
  case IR_LOC_REG:
    if (v->reg != reg)
      ebpf_emit(e->code, MOV(v->reg, reg));
    break;
  case IR_LOC_STACK:
    ebpf_emit(e->code, STXDW(BPF_REG_10, v->offset, reg));
    break;
  default:
    fatal("cannot store into an immediate\n");
  }
}

/* Copies `size` bytes between stack slots. */
static void copy_stack(emitter *e, int16_t dst, const ir_value *src,
                       size_t size) {
  size_t done = 0;

  if (src->loc_kind == IR_LOC_STACK) {
    while (done < size) {
      ebpf_emit(e->code, LDXDW(SCRATCH, src->offset + (int)done, BPF_REG_10));
      ebpf_emit(e->code, STXDW(BPF_REG_10, dst + (int)done, SCRATCH));
      done += 8;
    }
    return;
  }

  /* Scalars are widened to one 8-byte slot. */
  load_reg(e, src, SCRATCH);
  ebpf_emit(e->code, STXDW(BPF_REG_10, dst, SCRATCH));
}

static void emit_load_str(emitter *e, const ir_insn *insn) {
  size_t len = insn->size;
  size_t i;

  /* Zero the whole slot first so short literals stay NUL terminated. */
  ebpf_emit(e->code, MOV_IMM(SCRATCH, 0));
  for (i = 0; i < ((len + 7) & ~(size_t)7); i += 8)
    ebpf_emit(e->code, STXDW(BPF_REG_10, insn->dst->offset + (int)i, SCRATCH));

  for (i = 0; i < len; i += 4) {
    uint32_t word = 0;
    size_t j;

    for (j = 0; j < 4 && i + j < len; j++)
      word |= (uint32_t)(uint8_t)insn->str[i + j] << (j * 8);

    ebpf_emit(e->code, STW_IMM(BPF_REG_10, insn->dst->offset + (int)i, word));
  }
}

static void emit_alu(emitter *e, const ir_insn *insn) {
  load_reg(e, insn->lhs, SCRATCH);

  if (insn->rhs->loc_kind == IR_LOC_IMM) {
    ebpf_emit(e->code, ALU_IMM(insn->imm, SCRATCH, insn->rhs->imm));
  } else {
    load_reg(e, insn->rhs, BPF_REG_1);
    ebpf_emit(e->code, ALU(insn->imm, SCRATCH, BPF_REG_1));
  }

  store_reg(e, insn->dst, SCRATCH);
}

static void emit_cmp(emitter *e, const ir_insn *insn) {
  load_reg(e, insn->lhs, SCRATCH);

  if (insn->rhs->loc_kind == IR_LOC_IMM) {
    ebpf_emit(e->code, JMP_IMM(insn->imm, SCRATCH, insn->rhs->imm, 2));
  } else {
    load_reg(e, insn->rhs, BPF_REG_1);
    ebpf_emit(e->code, JMP(insn->imm, SCRATCH, BPF_REG_1, 2));
  }

  ebpf_emit(e->code, MOV_IMM(SCRATCH, 0));
  ebpf_emit(e->code, JMP_IMM(BPF_JA, 0, 0, 1));
  ebpf_emit(e->code, MOV_IMM(SCRATCH, 1));

  store_reg(e, insn->dst, SCRATCH);
}

static void emit_helper(emitter *e, const ir_insn *insn) {
  if (insn->imm < 0)
    fatal("unsupported builtin in IR\n");

  if (insn->imm == 16) { /* BPF_FUNC_get_current_comm */
    ebpf_emit(e->code, MOV(BPF_REG_1, BPF_REG_10));
    ebpf_emit(e->code, ALU_IMM(BPF_ADD, BPF_REG_1, insn->dst->offset));
    ebpf_emit(e->code, MOV_IMM(BPF_REG_2, insn->size ? insn->size : 16));
  }

  ebpf_emit(e->code, CALL(insn->imm));

  /*
   * get_current_pid_tgid returns (tgid << 32) | tid; pid() is the thread
   * group id, tid() is the low half. uid/gid share the same layout.
   */
  if ((insn->imm == 14 || insn->imm == 15) && insn->string_storage)
    ebpf_emit(e->code, ALU_IMM(BPF_RSH, SCRATCH, 32));
  if ((insn->imm == 14 || insn->imm == 15) && !insn->string_storage)
    ebpf_emit(e->code, ALU_IMM(BPF_LSH, SCRATCH, 32));
  if ((insn->imm == 14 || insn->imm == 15) && !insn->string_storage)
    ebpf_emit(e->code, ALU_IMM(BPF_RSH, SCRATCH, 32));

  if (insn->imm != 16)
    store_reg(e, insn->dst, SCRATCH);
}

static void emit_load_ctx(emitter *e, const ir_insn *insn) {
  switch (insn->size) {
  case 1:
    ebpf_emit(e->code, LDXB(SCRATCH, insn->imm, CTX));
    break;
  case 2:
    ebpf_emit(e->code, LDXH(SCRATCH, insn->imm, CTX));
    break;
  case 4:
    ebpf_emit(e->code, LDXW(SCRATCH, insn->imm, CTX));
    break;
  default:
    ebpf_emit(e->code, LDXDW(SCRATCH, insn->imm, CTX));
    break;
  }

  store_reg(e, insn->dst, SCRATCH);
}

static void emit_probe_read(emitter *e, const ir_insn *insn) {
  if (insn->string_storage == 2) {
    /* Pointer field: load the address from the struct, then read the bytes. */
    load_reg(e, insn->lhs, BPF_REG_3);
    if (insn->imm)
      ebpf_emit(e->code, ALU_IMM(BPF_ADD, BPF_REG_3, insn->imm));
    ebpf_emit(e->code, LDXDW(BPF_REG_3, 0, BPF_REG_3));

    ebpf_emit(e->code, MOV(BPF_REG_1, BPF_REG_10));
    ebpf_emit(e->code, ALU_IMM(BPF_ADD, BPF_REG_1, insn->dst->offset));
    ebpf_emit(e->code, MOV_IMM(BPF_REG_2, insn->size ? insn->size : 16));
    ebpf_emit(e->code, CALL(BPF_FUNC_probe_read_str));
    return;
  }

  load_reg(e, insn->lhs, BPF_REG_3);
  if (insn->imm)
    ebpf_emit(e->code, ALU_IMM(BPF_ADD, BPF_REG_3, insn->imm));

  ebpf_emit(e->code, MOV(BPF_REG_1, BPF_REG_10));
  ebpf_emit(e->code, ALU_IMM(BPF_ADD, BPF_REG_1, insn->dst->offset));
  ebpf_emit(e->code, MOV_IMM(BPF_REG_2, insn->size));
  ebpf_emit(e->code, CALL(BPF_FUNC_probe_read_kernel));
}

/* Reads a tracepoint string field, which may be inline bytes or a pointer. */
static void emit_load_ctx_str(emitter *e, const ir_insn *insn) {
  size_t size = insn->size ? insn->size : 16;
  size_t i;

  /* Zero the destination first so short strings stay NUL terminated. */
  ebpf_emit(e->code, MOV_IMM(SCRATCH, 0));
  for (i = 0; i < ((size + 7) & ~(size_t)7); i += 8)
    ebpf_emit(e->code, STXDW(BPF_REG_10, insn->dst->offset + (int)i, SCRATCH));

  if (insn->string_storage == 2) {
    /* const char *field: the field holds the address of the bytes. */
    ebpf_emit(e->code, LDXDW(BPF_REG_3, insn->imm, CTX));
  } else {
    /* char field[N]: the field address is the data. */
    ebpf_emit(e->code, MOV(BPF_REG_3, CTX));
    ebpf_emit(e->code, ALU_IMM(BPF_ADD, BPF_REG_3, insn->imm));
  }

  ebpf_emit(e->code, MOV(BPF_REG_1, BPF_REG_10));
  ebpf_emit(e->code, ALU_IMM(BPF_ADD, BPF_REG_1, insn->dst->offset));
  ebpf_emit(e->code, MOV_IMM(BPF_REG_2, size));
  ebpf_emit(e->code, CALL(BPF_FUNC_probe_read_str));
}

/* Ensures a map key has a stack address, as required by the helpers. */
static void materialize_key(emitter *e, const ir_value *key) {
  /* Aggregates already live in a stack slot; only scalars need a spill. */
  if (key->loc_kind == IR_LOC_STACK && key->type.kind == SEMA_TYPE_STR)
    return;

  load_reg(e, key, SCRATCH);
  ebpf_emit(e->code, STXDW(BPF_REG_10, key->offset, SCRATCH));
}

static void emit_map_lookup(emitter *e, const ir_insn *insn) {
  materialize_key(e, insn->lhs);

  ebpf_emit_mapld(e->code, BPF_REG_1, insn->map->fd);
  ebpf_emit(e->code, MOV(BPF_REG_2, BPF_REG_10));
  ebpf_emit(e->code, ALU_IMM(BPF_ADD, BPF_REG_2, insn->lhs->offset));
  ebpf_emit(e->code, CALL(BPF_FUNC_map_lookup_elem));

  /* The verifier requires a NULL check before any dereference. */
  ebpf_emit(e->code, JMP_IMM(BPF_JEQ, SCRATCH, 0, 2));
  ebpf_emit(e->code, LDXDW(SCRATCH, 0, SCRATCH));
  store_reg(e, insn->dst, SCRATCH);
}

static void emit_map_update(emitter *e, const ir_insn *insn) {
  materialize_key(e, insn->lhs);

  if (insn->rhs->loc_kind == IR_LOC_STACK &&
      insn->rhs->type.kind == SEMA_TYPE_STR) {
    /* The value already occupies a suitable stack slot. */
  } else {
    load_reg(e, insn->rhs, SCRATCH);
    ebpf_emit(e->code, STXDW(BPF_REG_10, insn->rhs->offset, SCRATCH));
  }

  ebpf_emit_mapld(e->code, BPF_REG_1, insn->map->fd);
  ebpf_emit(e->code, MOV(BPF_REG_2, BPF_REG_10));
  ebpf_emit(e->code, ALU_IMM(BPF_ADD, BPF_REG_2, insn->lhs->offset));
  ebpf_emit(e->code, MOV(BPF_REG_3, BPF_REG_10));
  ebpf_emit(e->code, ALU_IMM(BPF_ADD, BPF_REG_3, insn->rhs->offset));
  ebpf_emit(e->code, MOV_IMM(BPF_REG_4, 0)); /* BPF_ANY */
  ebpf_emit(e->code, CALL(BPF_FUNC_map_update_elem));
}

static void emit_output(emitter *e, const ir_insn *insn, int perf_fd) {
  ebpf_emit(e->code, MOV(BPF_REG_1, CTX));
  ebpf_emit_mapld(e->code, BPF_REG_2, perf_fd);
  ebpf_emit(e->code, MOV_IMM(BPF_REG_3, -1)); /* BPF_F_CURRENT_CPU */
  ebpf_emit(e->code, MOV(BPF_REG_4, BPF_REG_10));
  ebpf_emit(e->code, ALU_IMM(BPF_ADD, BPF_REG_4, insn->lhs->offset));
  ebpf_emit(e->code, MOV_IMM(BPF_REG_5, insn->size));
  ebpf_emit(e->code, CALL(BPF_FUNC_perf_event_output));
}

/*
 * Ring buffer output: bpf_ringbuf_output(map, data, size, 0). The first eight
 * bytes of the payload carry the out() call index so user space can pick the
 * right format string.
 */
static void emit_ring_output(emitter *e, const ir_insn *insn, int ring_fd,
                             size_t call_id) {
  ebpf_emit_mapld(e->code, BPF_REG_1, ring_fd);
  ebpf_emit(e->code, MOV(BPF_REG_2, BPF_REG_10));
  ebpf_emit(e->code, ALU_IMM(BPF_ADD, BPF_REG_2, insn->lhs->offset));
  ebpf_emit(e->code, MOV_IMM(BPF_REG_3, insn->size)); /* includes the header */
  ebpf_emit(e->code, MOV_IMM(BPF_REG_4, 0));
  (void)call_id;
  ebpf_emit(e->code, CALL(BPF_FUNC_ringbuf_output));
}

void ir_emit_program_ex(ebpf_t *code, const ir_program *prog, int perf_fd,
                        int ring_fd) {
  emitter e = {.code = code, .prog = prog};
  size_t i;
  size_t call_id = 0;

  ebpf_emit(code, MOV(CTX, BPF_REG_1)); /* save the probe context */

  for (i = 0; i < prog->count; i++) {
    const ir_insn *insn = &prog->insns[i];

    switch (insn->op) {
    case IR_LABEL:
      label_record(&e, insn->imm, instruction_count(&e));
      break;
    case IR_LOAD_IMM:
      load_reg(&e, &(ir_value){.loc_kind = IR_LOC_IMM, .imm = insn->imm},
               SCRATCH);
      store_reg(&e, insn->dst, SCRATCH);
      break;
    case IR_MOV:
      load_reg(&e, insn->lhs, SCRATCH);
      store_reg(&e, insn->dst, SCRATCH);
      break;
    case IR_STORE:
      copy_stack(&e, insn->dst->offset, insn->lhs, insn->size);
      break;
    case IR_STORE_IMM:
      ebpf_emit(code, MOV_IMM(SCRATCH, insn->imm));
      ebpf_emit(code, STXDW(BPF_REG_10, insn->dst->offset, SCRATCH));
      break;
    case IR_LOAD:
      ebpf_emit(code, LDXDW(SCRATCH, insn->lhs->offset, BPF_REG_10));
      store_reg(&e, insn->dst, SCRATCH);
      break;
    case IR_LOAD_STR:
      emit_load_str(&e, insn);
      break;
    case IR_LOAD_CTX:
      emit_load_ctx(&e, insn);
      break;
    case IR_LOAD_CTX_STR:
      emit_load_ctx_str(&e, insn);
      break;
    case IR_PROBE_READ:
      emit_probe_read(&e, insn);
      break;
    case IR_ALU:
      emit_alu(&e, insn);
      break;
    case IR_CMP:
      emit_cmp(&e, insn);
      break;
    case IR_HELPER:
      emit_helper(&e, insn);
      break;
    case IR_MAP_LOOKUP:
      emit_map_lookup(&e, insn);
      break;
    case IR_MAP_UPDATE:
      emit_map_update(&e, insn);
      break;
    case IR_EMIT:
      if (ring_fd >= 0)
        emit_ring_output(&e, insn, ring_fd, call_id++);
      else
        emit_output(&e, insn, perf_fd);
      break;
    case IR_JMP:
    case IR_JMP_FALSE:
      /* The offset is patched once every label position is known. */
      if (insn->op == IR_JMP) {
        jump_record(&e, i, instruction_count(&e));
        ebpf_emit(code, JMP_IMM(BPF_JA, 0, 0, 0));
      } else {
        load_reg(&e, insn->lhs, SCRATCH);
        jump_record(&e, i, instruction_count(&e));
        ebpf_emit(code, JMP_IMM(BPF_JEQ, SCRATCH, 0, 0));
      }
      break;
    case IR_EXIT:
      ebpf_emit(code, MOV_IMM(SCRATCH, 0));
      ebpf_emit(code, EXIT);
      break;
    default:
      fatal("unhandled IR op %d\n", insn->op);
    }
  }

  /* Second pass: turn label ids into relative instruction offsets. */
  for (i = 0; i < e.jump_count; i++) {
    size_t ir_index = e.jump_at[i * 2];
    size_t at = e.jump_at[i * 2 + 1];
    int label = prog->insns[ir_index].imm;
    size_t target;
    long offset;

    if ((size_t)label >= e.label_cap)
      fatal("jump to undefined label L%d\n", label);

    target = e.label_pos[label];
    offset = (long)target - (long)at - 1;

    if (offset < 0)
      fatal("eBPF does not allow backward jumps (label L%d)\n", label);
    if (offset > INT16_MAX)
      fatal("jump offset too large\n");

    code->prog[at].off = (int16_t)offset;
  }

  free(e.label_pos);
  free(e.jump_at);
}

void ir_emit_program(ebpf_t *code, const ir_program *prog, int perf_fd) {
  ir_emit_program_ex(code, prog, perf_fd, -1);
}
