#include <inttypes.h>
#include <limits.h>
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

static bool imm32(int64_t value) {
  return value >= INT32_MIN && value <= INT32_MAX;
}

static void emit_load_imm(ebpf_t *code, int reg, int64_t imm) {
  if (imm32(imm)) {
    ebpf_emit(code, MOV_IMM(reg, (int32_t)imm));
    return;
  }

  ebpf_emit(code,
            INSN(BPF_LD | BPF_DW | BPF_IMM, reg, 0, 0, (int32_t)(uint64_t)imm));
  ebpf_emit(code, INSN(0, 0, 0, 0, (int32_t)((uint64_t)imm >> 32)));
}

typedef struct emitter {
  ebpf_t *code;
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
  return ebpf_count(e->code);
}

/* Loads a scalar into `reg`, honouring its allocated location. */
static void load_reg(emitter *e, const ir_value *v, int reg) {
  if (!v)
    return;

  switch (v->loc_kind) {
  case IR_LOC_IMM:
    emit_load_imm(e->code, reg, v->imm);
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

/* Bytes the destination slot occupies; a store never leaves it. */
static size_t store_span(const ir_insn *insn) {
  size_t span = insn->dst->type.size;

  if (span < insn->size)
    span = insn->size;
  if (span < 8)
    span = 8;

  return (span + 7) & ~(size_t)7;
}

/* Zeroes the stack slot at `dst`, which keeps padding and short strings well
 * defined and gives the map keys a deterministic tail. */
static void zero_slot(emitter *e, int16_t dst, size_t span) {
  size_t done;

  ebpf_emit(e->code, MOV_IMM(SCRATCH, 0));
  for (done = 0; done < span; done += 8)
    ebpf_emit(e->code, STXDW(BPF_REG_10, dst + (int)done, SCRATCH));
}

/*
 * Writes `copy` bytes of `src` into the stack slot at `dst` and leaves the
 * rest of the slot zeroed. `copy` is clamped to the source slot, so a short
 * source is never read past its own storage.
 */
static void copy_stack(emitter *e, int16_t dst, size_t span,
                       const ir_value *src, size_t copy) {
  size_t done;

  zero_slot(e, dst, span);

  if (src->loc_kind != IR_LOC_STACK) {
    /* Scalars and immediates have no memory of their own. */
    load_reg(e, src, SCRATCH);
    ebpf_emit(e->code, STXDW(BPF_REG_10, dst, SCRATCH));
    return;
  }

  for (done = 0; done < copy; done += 8) {
    ebpf_emit(e->code, LDXDW(SCRATCH, src->offset + (int)done, BPF_REG_10));
    ebpf_emit(e->code, STXDW(BPF_REG_10, dst + (int)done, SCRATCH));
  }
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

  if (insn->rhs->loc_kind == IR_LOC_IMM && imm32(insn->rhs->imm)) {
    ebpf_emit(e->code, ALU_IMM(insn->imm, SCRATCH, (int32_t)insn->rhs->imm));
  } else {
    load_reg(e, insn->rhs, BPF_REG_1);
    ebpf_emit(e->code, ALU(insn->imm, SCRATCH, BPF_REG_1));
  }

  store_reg(e, insn->dst, SCRATCH);
}

static void emit_cmp(emitter *e, const ir_insn *insn) {
  load_reg(e, insn->lhs, SCRATCH);

  if (insn->rhs->loc_kind == IR_LOC_IMM && imm32(insn->rhs->imm)) {
    ebpf_emit(e->code, JMP_IMM(insn->imm, SCRATCH, (int32_t)insn->rhs->imm, 2));
  } else {
    load_reg(e, insn->rhs, BPF_REG_1);
    ebpf_emit(e->code, JMP(insn->imm, SCRATCH, BPF_REG_1, 2));
  }

  ebpf_emit(e->code, MOV_IMM(SCRATCH, 0));
  ebpf_emit(e->code, JMP_IMM(BPF_JA, 0, 0, 1));
  ebpf_emit(e->code, MOV_IMM(SCRATCH, 1));

  store_reg(e, insn->dst, SCRATCH);
}

/*
 * String comparison. Both operands already live in frame slots, so the compare
 * is unrolled over at most `insn->size` bytes, the shorter of the two buffers:
 *
 *   r0 = 0
 *   for i in 0..n-1:
 *     r4 = a[i] ; r5 = b[i]
 *     if r4 != r5: r0 = r4 - r5 ; goto store
 *     if r4 == 0 : goto store          ; both strings ended
 *   store: *(dst) = r0
 *
 * The result is the signed difference of the first differing bytes, so it is 0
 * exactly when the strings match and its sign reports their order, as
 * strcmp(3) does. bpftrace stops at the same two points but only distinguishes
 * equal from different; keeping the difference lets `strcmp(a, b) < 0` work,
 * which is what the "use strcmp() for strings" diagnostic suggests.
 *
 * R4 and R5 carry the bytes and R0 the result, so the allocated R6-R8 are left
 * alone; no helper is called, so the caller-saved registers are free.
 */
static void emit_strcmp(emitter *e, const ir_insn *insn) {
  size_t n = insn->size;
  size_t i;

  if (insn->lhs->loc_kind != IR_LOC_STACK ||
      insn->rhs->loc_kind != IR_LOC_STACK)
    fatal("strcmp needs both strings in frame slots\n");

  /* Result 0 unless a differing byte is found; the equal path stores it. */
  ebpf_emit(e->code, MOV_IMM(SCRATCH, 0));

  /*
   * Offsets are counted from the first load: 4n is the jump over the
   * difference, 4n+1 the copy of the differing byte and 4n+3 the store.
   */
  for (i = 0; i < n; i++) {
    ebpf_emit(e->code, LDXB(BPF_REG_4, insn->lhs->offset + (int)i, BPF_REG_10));
    ebpf_emit(e->code, LDXB(BPF_REG_5, insn->rhs->offset + (int)i, BPF_REG_10));
    ebpf_emit(e->code,
              JMP(BPF_JNE, BPF_REG_4, BPF_REG_5, (int16_t)(4 * (n - i) - 2)));
    ebpf_emit(e->code,
              JMP_IMM(BPF_JEQ, BPF_REG_4, 0, (int16_t)(4 * (n - i) - 4)));
  }

  if (n) {
    ebpf_emit(e->code, JMP_IMM(BPF_JA, 0, 0, 2)); /* both strings ended */
    ebpf_emit(e->code, MOV(SCRATCH, BPF_REG_4));
    ebpf_emit(e->code, ALU(BPF_SUB, SCRATCH, BPF_REG_5));
  }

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
  if (insn->imm == 14 || insn->imm == 15) {
    if (insn->string_storage) {
      ebpf_emit(e->code, ALU_IMM(BPF_RSH, SCRATCH, 32));
    } else {
      ebpf_emit(e->code, ALU_IMM(BPF_LSH, SCRATCH, 32));
      ebpf_emit(e->code, ALU_IMM(BPF_RSH, SCRATCH, 32));
    }
  }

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
    /*
     * Pointer field: probe_read_str only fills up to the NUL terminator, so
     * zero the slot first and leave no uninitialized tail behind. A byte-wise
     * comparison such as strcmp() then never reads uninitialized stack.
     */
    size_t span = ((insn->size ? insn->size : 16) + 7) & ~(size_t)7;

    zero_slot(e, insn->dst->offset, span);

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

/*
 * bpf_map_lookup_elem returns a pointer to the value or NULL. A missing key
 * reads as 0, so both paths write the destination slot: the hit path copies
 * the value, the miss path leaves the slot zeroed. The NULL check comes before
 * the copy because the verifier rejects an unguarded dereference.
 */
static void emit_map_lookup(emitter *e, const ir_insn *insn) {
  size_t slot = insn->dst->type.size ? insn->dst->type.size : 8;
  size_t value = insn->map->decl->value.size;
  size_t copy = value && value < slot ? value : slot;
  int words = (int)((copy + 7) / 8);
  int slot_words = (int)((slot + 7) / 8);
  size_t done;
  int tail = slot_words > words ? 1 + (slot_words - words) : 0;

  if (insn->dst->loc_kind != IR_LOC_STACK)
    fatal("a map value needs a stack slot\n");
  if (insn->lhs->loc_kind != IR_LOC_STACK)
    fatal("a map key needs a stack slot\n");

  ebpf_emit_mapld(e->code, BPF_REG_1, insn->map->fd);
  ebpf_emit(e->code, MOV(BPF_REG_2, BPF_REG_10));
  ebpf_emit(e->code, ALU_IMM(BPF_ADD, BPF_REG_2, insn->lhs->offset));
  ebpf_emit(e->code, CALL(BPF_FUNC_map_lookup_elem));

  /* Skipped when the key is missing: the copy, the tail and the jump. */
  ebpf_emit(e->code,
            JMP_IMM(BPF_JEQ, SCRATCH, 0, (int16_t)(2 * words + tail + 1)));

  for (done = 0; done < (size_t)words * 8; done += 8) {
    ebpf_emit(e->code, LDXDW(BPF_REG_1, (int)done, SCRATCH));
    ebpf_emit(e->code,
              STXDW(BPF_REG_10, insn->dst->offset + (int)done, BPF_REG_1));
  }

  if (tail) {
    /* The slot is wider than the map value: clear what is left. */
    ebpf_emit(e->code, MOV_IMM(SCRATCH, 0));
    for (done = (size_t)words * 8; done < (size_t)slot_words * 8; done += 8)
      ebpf_emit(e->code,
                STXDW(BPF_REG_10, insn->dst->offset + (int)done, SCRATCH));
  }

  ebpf_emit(e->code, JMP_IMM(BPF_JA, 0, 0, (int16_t)(slot_words + 1)));

  /* Miss: the value reads as zero. */
  zero_slot(e, insn->dst->offset, (size_t)slot_words * 8);
}

/*
 * Both the key and the value reach the helper by address. Lowering already
 * copied them into their own frame slots, sized like the map declaration.
 */
static void emit_map_update(emitter *e, const ir_insn *insn) {
  if (insn->lhs->loc_kind != IR_LOC_STACK ||
      insn->rhs->loc_kind != IR_LOC_STACK)
    fatal("a map key and value need stack slots\n");

  ebpf_emit_mapld(e->code, BPF_REG_1, insn->map->fd);
  ebpf_emit(e->code, MOV(BPF_REG_2, BPF_REG_10));
  ebpf_emit(e->code, ALU_IMM(BPF_ADD, BPF_REG_2, insn->lhs->offset));
  ebpf_emit(e->code, MOV(BPF_REG_3, BPF_REG_10));
  ebpf_emit(e->code, ALU_IMM(BPF_ADD, BPF_REG_3, insn->rhs->offset));
  ebpf_emit(e->code, MOV_IMM(BPF_REG_4, 0)); /* BPF_ANY */
  ebpf_emit(e->code, CALL(BPF_FUNC_map_update_elem));
}

/*
 * Ring buffer output: bpf_ringbuf_output(map, data, size, 0). The first eight
 * bytes of the payload carry the out() call index so user space can pick the
 * right format string.
 */
static void emit_ring_output(emitter *e, const ir_insn *insn, int ring_fd) {
  ebpf_emit_mapld(e->code, BPF_REG_1, ring_fd);
  ebpf_emit(e->code, MOV(BPF_REG_2, BPF_REG_10));
  ebpf_emit(e->code, ALU_IMM(BPF_ADD, BPF_REG_2, insn->lhs->offset));
  ebpf_emit(e->code, MOV_IMM(BPF_REG_3, insn->size)); /* includes the header */
  ebpf_emit(e->code, MOV_IMM(BPF_REG_4, 0));
  ebpf_emit(e->code, CALL(BPF_FUNC_ringbuf_output));
}

void ir_emit_program(ebpf_t *code, const ir_program *prog, int ring_fd) {
  emitter e = {.code = code};
  size_t i;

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
    case IR_STORE: {
      size_t span = store_span(insn);
      size_t copy = insn->size ? insn->size : span;

      if (copy > span)
        copy = span;
      copy_stack(&e, insn->dst->offset, span, insn->lhs, copy);
      break;
    }
    case IR_STORE_IMM:
      emit_load_imm(code, SCRATCH, insn->imm);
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
    case IR_STRCMP:
      emit_strcmp(&e, insn);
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
      emit_ring_output(&e, insn, ring_fd);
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

    /*
     * A negative offset is the back edge of a for loop. The verifier accepts it
     * when it can bound the trip count, which lowering guarantees for a range
     * whose end it can prove.
     */
    if (offset < INT16_MIN || offset > INT16_MAX)
      fatal("jump to L%d is out of range\n", label);

    code->prog[at].off = (int16_t)offset;
  }

  free(e.label_pos);
  free(e.jump_at);
}
