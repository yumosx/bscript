#include <ctype.h>
#include <linux/bpf.h>
#include <stdlib.h>
#include <string.h>

#include "arch.h"
#include "ir.h"
#include "log.h"
#include "memory.h"

/*
 * Lowering: typed AST -> linear three-address IR.
 *
 * Every expression produces an ir_value. Constants become IR_LOC_IMM so they
 * never consume a register or a stack slot. Aggregates always live on the
 * stack; only 8-byte scalars are register candidates.
 *
 * Helper arguments that must be addresses (map keys and values) get their own
 * frame slot sized like the map declaration, and the value is copied into it
 * right before the call. A constant key therefore becomes an IR_STORE_IMM into
 * its slot instead of an immediate the emitter cannot point at.
 */

typedef struct lower {
  ir_program *prog;
  sema_ctx *ctx;
  sema_scope *scope;
  /* Counted loops being lowered now; any depth pins variables to the frame. */
  unsigned loop_depth;
} lower;

static ir_value *lower_expr(lower *l, const node_t *node);

/* Variable values are shared across references to the same symbol. */
static ir_value *lower_symbol_value(lower *l, const node_t *var,
                                    sema_symbol *symbol) {
  size_t i;

  for (i = 0; i < l->prog->value_count; i++) {
    ir_value *v = l->prog->values[i];

    if (v->name && strcmp(v->name, var->name) == 0 && !v->origin)
      return v;
  }

  {
    ir_value *v = ir_new_value(l->prog, symbol->type, NULL);
    v->name = symbol->name;
    return v;
  }
}

static ir_value *lower_temp(lower *l, const node_t *node) {
  return ir_new_value(l->prog, sema_type_of(l->ctx, node), node);
}

/*
 * Copies `src` into a fresh value that lives in memory, sized like the map
 * declaration (`type`). The emitter writes the copy into the frame slot, so
 * constants get one too; a shorter source is zero padded, and a map value
 * never reads past the source slot.
 */
static ir_value *lower_addressable(lower *l, ir_value *src, sema_type type,
                                   source_pos_t pos) {
  size_t want = type.size ? type.size : sizeof(int64_t);
  size_t have = src->type.size ? src->type.size : sizeof(int64_t);
  ir_value *dst = ir_new_value(l->prog, type, src->origin);
  ir_insn *insn;

  dst->needs_address = true;
  ir_use(l->prog, src);

  if (src->loc_kind == IR_LOC_IMM) {
    insn = ir_emit(l->prog, IR_STORE_IMM, pos);
    insn->dst = dst;
    insn->imm = src->imm;
  } else {
    insn = ir_emit(l->prog, IR_STORE, pos);
    insn->dst = dst;
    insn->lhs = src;
    insn->size = (uint32_t)(have < want ? have : want);
  }

  ir_define(l->prog, dst);
  return dst;
}

/* Emits `dst = src`, using a store for aggregates and a move for scalars. */
static void lower_assign_value(lower *l, ir_value *dst, ir_value *src,
                               source_pos_t pos) {
  ir_insn *insn;

  ir_use(l->prog, src);

  if (src->loc_kind == IR_LOC_IMM && dst->type.kind == SEMA_TYPE_INT) {
    insn = ir_emit(l->prog, IR_LOAD_IMM, pos);
    insn->dst = dst;
    insn->imm = src->imm;
  } else if (dst->type.kind == SEMA_TYPE_STR) {
    insn = ir_emit(l->prog, IR_STORE, pos);
    insn->dst = dst;
    insn->lhs = src;
    insn->size = dst->type.size;
  } else {
    insn = ir_emit(l->prog, IR_MOV, pos);
    insn->dst = dst;
    insn->lhs = src;
  }

  ir_define(l->prog, dst);
}

static ir_value *lower_int(lower *l, const node_t *node) {
  return ir_new_imm(l->prog, node->integer);
}

static ir_value *lower_unary(lower *l, const node_t *node) {
  ir_value *right = lower_expr(l, node->expr.right);
  ir_value *zero;
  ir_value *dst;
  ir_insn *insn;

  if (node->expr.opcode == OP_NEG && right->loc_kind == IR_LOC_IMM) {
    dst = ir_new_imm(l->prog, -right->imm);
    return dst;
  }

  zero = ir_new_imm(l->prog, 0);
  dst = ir_new_value(l->prog, sema_type_int, node);
  insn = ir_emit(l->prog, IR_ALU, node->pos);
  insn->dst = dst;
  insn->lhs = zero;
  insn->rhs = right;
  insn->imm = BPF_SUB;
  ir_use(l->prog, zero);
  ir_use(l->prog, right);
  ir_define(l->prog, dst);
  return dst;
}

static ir_value *lower_str(lower *l, const node_t *node) {
  ir_value *dst = lower_temp(l, node);
  ir_insn *insn = ir_emit(l->prog, IR_LOAD_STR, node->pos);

  insn->dst = dst;
  insn->str = node->name;
  insn->size = strlen(node->name) + 1;
  ir_define(l->prog, dst);
  return dst;
}

static ir_value *lower_var(lower *l, const node_t *node) {
  sema_symbol *symbol = sema_scope_lookup(l->scope, node->name);
  ir_value *value;

  if (!symbol)
    return lower_temp(l, node); /* error already reported by sema */

  value = lower_symbol_value(l, node, symbol);

  /*
   * A variable read or written inside a loop is live across the back edge,
   * which its linear live range cannot express: the allocator would see the
   * value die at its last use in the body and hand the register to a temporary
   * that the next iteration overwrites. Such variables keep their frame slot.
   */
  if (l->loop_depth)
    value->needs_address = true;

  ir_use(l->prog, value);
  return value;
}

/*
 * strcmp(a, b) compares two frame-resident strings byte by byte, the way
 * bpftrace does: the comparison stops at the first difference or at the shared
 * NUL terminator, and neither side is read past the shorter buffer.
 *
 * The length is min(size(a), size(b)), the smaller of the two type sizes, and
 * nothing shortens it further: 16 for comm(), strlen + 1 for a literal, 64 for
 * a `str` variable or map value, str() length for a kernel string field. That
 * is the same rule bpftrace applies, so identical scripts compare identical
 * prefixes. The unrolled code grows with the length and `ebpf_emit` grows the
 * program buffer to hold it.
 */
static ir_value *lower_strcmp(lower *l, const node_t *node) {
  const node_t *left_node = node->call.args;
  const node_t *right_node = left_node ? left_node->next : NULL;
  ir_value *dst = lower_temp(l, node);
  ir_value *left;
  ir_value *right;
  ir_insn *insn;
  size_t n;

  if (!left_node || !right_node)
    return dst; /* sema already rejected the call */

  left = lower_expr(l, left_node);
  right = lower_expr(l, right_node);

  if (!left || !right || left->type.kind != SEMA_TYPE_STR ||
      right->type.kind != SEMA_TYPE_STR)
    return dst; /* sema already rejected the arguments */

  ir_use(l->prog, left);
  ir_use(l->prog, right);

  n = left->type.size < right->type.size ? left->type.size : right->type.size;

  insn = ir_emit(l->prog, IR_STRCMP, node->pos);
  insn->dst = dst;
  insn->lhs = left;
  insn->rhs = right;
  insn->size = (uint32_t)n;
  ir_define(l->prog, dst);
  return dst;
}

static ir_value *lower_call(lower *l, const node_t *node) {
  ir_value *dst;
  ir_insn *insn;

  if (strcmp(node->name, "strcmp") == 0)
    return lower_strcmp(l, node);

  dst = lower_temp(l, node);
  insn = ir_emit(l->prog, IR_HELPER, node->pos);

  insn->dst = dst;
  insn->size = 0; /* no arguments for the scalar builtins */

  if (strcmp(node->name, "pid") == 0) {
    insn->imm = 14;           /* BPF_FUNC_get_current_pid_tgid */
    insn->string_storage = 1; /* take the high 32 bits */
  } else if (strcmp(node->name, "tid") == 0) {
    insn->imm = 14;
    insn->string_storage = 0; /* low 32 bits */
  } else if (strcmp(node->name, "uid") == 0) {
    insn->imm = 15; /* BPF_FUNC_get_current_uid_gid */
    insn->string_storage = 1;
  } else if (strcmp(node->name, "gid") == 0) {
    insn->imm = 15;
    insn->string_storage = 0;
  } else if (strcmp(node->name, "cpu") == 0) {
    insn->imm = 8; /* BPF_FUNC_get_smp_processor_id */
  } else if (strcmp(node->name, "ns") == 0) {
    insn->imm = 5; /* BPF_FUNC_ktime_get_ns */
  } else if (strcmp(node->name, "comm") == 0) {
    insn->imm = 16;  /* BPF_FUNC_get_current_comm */
    insn->size = 16; /* TASK_COMM_LEN */
  } else {
    insn->imm = -1; /* handled by later stages or rejected by sema */
  }

  ir_define(l->prog, dst);
  return dst;
}

static int alu_op(int opcode) {
  switch (opcode) {
  case OP_ADD:
    return 0x00; /* BPF_ADD */
  case OP_SUB:
    return 0x10; /* BPF_SUB */
  case OP_MUL:
    return 0x20; /* BPF_MUL */
  case OP_DIV:
    return 0x30; /* BPF_DIV */
  case OP_OR:
    return 0x40; /* BPF_OR */
  case OP_AND:
    return 0x50; /* BPF_AND */
  case OP_LSH:
    return 0x60; /* BPF_LSH */
  case OP_RSH:
    return 0x70; /* BPF_RSH */
  case OP_MOD:
    return 0x90; /* BPF_MOD */
  case OP_XOR:
    return 0xa0; /* BPF_XOR */
  default:
    return 0;
  }
}

/*
 * Integer values are signed 64-bit, so ordering comparisons use the signed
 * jump forms: `0 - 1 < 0` must be true, which BPF_JLT (unsigned) denies.
 * Equality is sign independent.
 */
static int jmp_op(int opcode) {
  switch (opcode) {
  case OP_EQ:
    return 0x10; /* BPF_JEQ */
  case OP_GT:
    return 0x60; /* BPF_JSGT */
  case OP_GE:
    return 0x70; /* BPF_JSGE */
  case OP_LT:
    return 0xc0; /* BPF_JSLT */
  case OP_LE:
    return 0xd0; /* BPF_JSLE */
  default:
    return 0x10;
  }
}

static bool is_comparison(int opcode) {
  return opcode == OP_EQ || opcode == OP_LT || opcode == OP_LE ||
         opcode == OP_GT || opcode == OP_GE;
}

/*
 * `(struct foo *) argN` reads the argument from the saved registers of the
 * probe context. sema already checked the source form and the probe type.
 */
static ir_value *lower_cast(lower *l, const node_t *node) {
  const char *source = node->cast.value;
  ir_value *dst = lower_temp(l, node);
  ir_insn *insn;
  int reg;

  if (strncmp(source, "arg", 3) != 0 || !isdigit((unsigned char)source[3]))
    return dst;

  reg = arch_reg_arg(atoi(source + 3));
  if (reg < 0) {
    /* Beyond the six register arguments: no memory to read. */
    log_warn("'%s' has no register; x86_64 passes six arguments in registers\n",
             source);
    return dst;
  }

  insn = ir_emit(l->prog, IR_LOAD_CTX, node->pos);
  insn->dst = dst;
  insn->imm = reg * arch_reg_width();
  insn->size = (uint32_t)arch_reg_width();
  ir_define(l->prog, dst);
  return dst;
}

static ir_value *lower_binary(lower *l, const node_t *node) {
  ir_value *left = lower_expr(l, node->expr.left);
  ir_value *right = lower_expr(l, node->expr.right);
  ir_value *dst = lower_temp(l, node);
  ir_insn *insn;
  int opcode = node->expr.opcode;

  ir_use(l->prog, left);
  ir_use(l->prog, right);

  /* Constant folding keeps immediates out of the register file. */
  if (left->loc_kind == IR_LOC_IMM && right->loc_kind == IR_LOC_IMM &&
      !is_comparison(opcode)) {
    int64_t a = left->imm, b = right->imm, result = 0;

    switch (opcode) {
    case OP_ADD:
      result = a + b;
      break;
    case OP_SUB:
      result = a - b;
      break;
    case OP_MUL:
      result = a * b;
      break;
    case OP_DIV:
      result = b ? a / b : 0;
      break;
    case OP_MOD:
      result = b ? a % b : 0;
      break;
    case OP_OR:
      result = a | b;
      break;
    case OP_AND:
      result = a & b;
      break;
    case OP_XOR:
      result = a ^ b;
      break;
    case OP_LSH:
      result = a << b;
      break;
    case OP_RSH:
      result = a >> b;
      break;
    default:
      break;
    }

    dst->loc_kind = IR_LOC_IMM;
    dst->imm = result;
    return dst;
  }

  insn = ir_emit(l->prog, is_comparison(opcode) ? IR_CMP : IR_ALU, node->pos);
  insn->dst = dst;
  insn->lhs = left;
  insn->rhs = right;
  insn->imm = is_comparison(opcode) ? jmp_op(opcode) : alu_op(opcode);
  ir_define(l->prog, dst);
  return dst;
}

static ir_value *lower_access(lower *l, const node_t *node) {
  const node_t *left = node->expr.left;
  sema_type type = sema_type_of(l->ctx, node);
  ir_value *dst = lower_temp(l, node);
  ir_insn *insn;

  if (left->type == NODE_VAR && strcmp(left->name, "args") == 0) {
    insn = ir_emit(l->prog,
                   type.kind == SEMA_TYPE_STR ? IR_LOAD_CTX_STR : IR_LOAD_CTX,
                   node->pos);
    insn->imm = (int32_t)type.offset;
    insn->size = type.size;
    insn->string_storage = type.string_storage;
  } else {
    ir_value *base = lower_expr(l, left);

    ir_use(l->prog, base);
    insn = ir_emit(l->prog, IR_PROBE_READ, node->pos);
    insn->lhs = base;
    insn->imm = (int32_t)type.offset;
    insn->size = type.size;
    insn->string_storage = type.string_storage;
  }

  insn->dst = dst;
  ir_define(l->prog, dst);
  return dst;
}

/* ---- histogram buckets ------------------------------------------------- */

/*
 * A `hist()` map stores one count per log2 bucket of its key, the same layout
 * bpftrace uses, so the number of map entries stays bounded no matter how
 * spread the values are. The bucket of `x` is:
 *
 *   0                     for x < 0
 *   1 + floor(log2(x))    for x >= 0   (x == 0 lands in bucket 1)
 *
 * so bucket 0 is "< 0" and bucket i >= 1 covers [2^(i-1), 2^i).
 *
 * Everything below is branch free: each step shifts by 0 or by its width, so
 * the shift amount is a value the verifier can bound. `1 << 32` does not fit
 * in an instruction immediate, so the first step tests the high half instead.
 */
static ir_value *emit_alu(lower *l, ir_value *lhs, ir_value *rhs, int op,
                          source_pos_t pos) {
  ir_value *dst = ir_new_value(l->prog, sema_type_int, NULL);
  ir_insn *insn = ir_emit(l->prog, IR_ALU, pos);

  insn->dst = dst;
  insn->lhs = lhs;
  insn->rhs = rhs;
  insn->imm = op;
  ir_use(l->prog, lhs);
  ir_use(l->prog, rhs);
  ir_define(l->prog, dst);
  return dst;
}

static ir_value *emit_cmp(lower *l, ir_value *lhs, ir_value *rhs, int op,
                          source_pos_t pos) {
  ir_value *dst = ir_new_value(l->prog, sema_type_int, NULL);
  ir_insn *insn = ir_emit(l->prog, IR_CMP, pos);

  insn->dst = dst;
  insn->lhs = lhs;
  insn->rhs = rhs;
  insn->imm = op;
  ir_use(l->prog, lhs);
  ir_use(l->prog, rhs);
  ir_define(l->prog, dst);
  return dst;
}

static ir_value *lower_histogram_bucket(lower *l, ir_value *value,
                                        source_pos_t pos) {
  /* shift, log2(shift): the two values each step needs. */
  static const struct {
    int shift;
    int log2_shift;
  } steps[] = {{16, 4}, {8, 3}, {4, 2}, {2, 1}, {1, 0}};
  ir_value *zero = ir_new_imm(l->prog, 0);
  ir_value *one = ir_new_imm(l->prog, 1);
  ir_value *bucket = one;
  ir_value *mask;
  ir_value *x;
  size_t i;

  /*
   * A negative key has no magnitude to bucket, so it masks to zero and the
   * result is masked back to bucket 0 at the end.
   */
  mask = emit_alu(l, one, emit_cmp(l, value, zero, BPF_JSLT, pos), BPF_SUB,
                  pos);                         /* 1 unless x < 0 */
  mask = emit_alu(l, zero, mask, BPF_SUB, pos); /* 0 or -1 */
  x = emit_alu(l, value, mask, BPF_AND, pos);

  /* Step 32: `x >= 2^32` does not fit an immediate, so test the high half. */
  {
    ir_value *high = emit_alu(l, x, ir_new_imm(l->prog, 32), BPF_RSH, pos);
    ir_value *amount = emit_alu(l, emit_cmp(l, high, zero, BPF_JNE, pos),
                                ir_new_imm(l->prog, 5), BPF_LSH, pos);

    x = emit_alu(l, x, amount, BPF_RSH, pos);
    bucket = emit_alu(l, bucket, amount, BPF_ADD, pos);
  }

  for (i = 0; i < ARRAY_SIZE(steps); i++) {
    /* `amount` is 0 or the shift itself, so the shift stays bounded. */
    ir_value *big =
        emit_cmp(l, x, ir_new_imm(l->prog, 1 << steps[i].shift), BPF_JGE, pos);
    ir_value *amount = emit_alu(
        l, big, ir_new_imm(l->prog, steps[i].log2_shift), BPF_LSH, pos);

    x = emit_alu(l, x, amount, BPF_RSH, pos);
    bucket = emit_alu(l, bucket, amount, BPF_ADD, pos);
  }

  /* Negative keys collapse back to bucket 0. */
  return emit_alu(l, bucket, mask, BPF_AND, pos);
}

/* A map read yields 0 for a missing key; dst is the value's frame slot. */
static ir_value *lower_map_read(lower *l, const node_t *node, ir_value *key) {
  sema_map *decl = sema_find_map(l->ctx, node->name);
  ir_value *dst = lower_temp(l, node);
  ir_insn *insn;

  dst->type = decl->value;
  dst->needs_address = true;

  ir_use(l->prog, key);

  insn = ir_emit(l->prog, IR_MAP_LOOKUP, node->pos);
  insn->dst = dst;
  insn->lhs = key;
  insn->map = ir_program_map(l->prog, decl);
  ir_define(l->prog, dst);
  return dst;
}

static ir_value *lower_map_ref(lower *l, const node_t *node) {
  sema_map *decl = sema_find_map(l->ctx, node->name);
  ir_value *key;

  if (!decl)
    return lower_temp(l, node); /* sema already reported the unknown map */

  key =
      lower_addressable(l, lower_expr(l, node->map.args), decl->key, node->pos);
  return lower_map_read(l, node, key);
}

static ir_value *lower_expr(lower *l, const node_t *node) {
  if (!node)
    return NULL;

  switch (node->type) {
  case NODE_INT:
    return lower_int(l, node);
  case NODE_STR:
    return lower_str(l, node);
  case NODE_VAR:
    return lower_var(l, node);
  case NODE_CALL:
    return lower_call(l, node);
  case NODE_MAP:
    return lower_map_ref(l, node);
  case NODE_CAST:
    return lower_cast(l, node);
  case NODE_EXPR:
    if (node->expr.opcode == OP_NEG)
      return lower_unary(l, node);
    if (node->expr.opcode == OP_ACCESS)
      return lower_access(l, node);
    return lower_binary(l, node);
  default:
    return lower_temp(l, node);
  }
}

/* Statements */

static void lower_stmt(lower *l, const node_t *stmt);

static void lower_declaration(lower *l, const node_t *stmt) {
  bool is_decl = stmt->type == NODE_DEC;
  const node_t *target = is_decl ? stmt->dec.var : stmt->assign.lval;
  const node_t *expr = is_decl ? stmt->dec.expr : stmt->assign.expr;
  ir_value *src = lower_expr(l, expr);
  ir_value *dst;

  if (target->type == NODE_MAP) {
    sema_map *decl = sema_find_map(l->ctx, target->name);
    ir_value *key;
    ir_value *value;
    ir_insn *insn;

    if (!decl)
      return; /* sema already reported the unknown map */

    key = lower_addressable(l, lower_expr(l, target->map.args), decl->key,
                            stmt->pos);
    value = lower_addressable(l, src, decl->value, stmt->pos);

    ir_use(l->prog, key);
    ir_use(l->prog, value);

    insn = ir_emit(l->prog, IR_MAP_UPDATE, stmt->pos);
    insn->lhs = key;
    insn->rhs = value;
    insn->map = ir_program_map(l->prog, decl);
    return;
  }

  dst = lower_var(l, target);
  lower_assign_value(l, dst, src, stmt->pos);
}

/*
 * Record fields are tagged with their offset inside the record, not with a
 * frame offset. The allocator places the whole staging area once and rewrites
 * these offsets, which keeps literals and variables from overlapping it.
 */
/*
 * The record staging area starts with an 8-byte call id used by the ring
 * buffer reader to select the format string. Field offsets are shifted by
 * that header, and the emitted size includes it.
 */
#define RECORD_HEADER_SIZE 8

static void lower_output(lower *l, const node_t *call) {
  const sema_record *record = sema_find_record(l->ctx, call);
  size_t i;

  if (!record)
    return; /* sema already rejected the call */

  /* Store the call id in the record header, at the record base. */
  {
    ir_value *header = ir_new_value(l->prog, sema_type_int, call);
    ir_insn *insn = ir_emit(l->prog, IR_STORE_IMM, call->pos);

    header->loc_kind = IR_LOC_STACK;
    header->offset = (int16_t)(RECORD_HEADER_SIZE + record->size);
    header->is_record = true;

    insn->dst = header;
    insn->imm = (int32_t)record->id;
    ir_define(l->prog, header);
  }

  for (i = 0; i < record->count; i++) {
    const sema_record_field *field = &record->fields[i];
    ir_value *src = lower_expr(l, field->arg);
    ir_value *dst = ir_new_value(l->prog, field->type, field->arg);
    ir_insn *insn;

    dst->loc_kind = IR_LOC_STACK;
    /*
     * Frame offset of this field: the record starts at r10-(header+size), so
     * the field sits at r10-(size-field->offset). record->size excludes the
     * header, which keeps the base and the first field distinct.
     */
    dst->offset = (int16_t)(record->size - field->offset);
    dst->is_record = true;

    ir_use(l->prog, src);

    insn = ir_emit(l->prog, IR_STORE, call->pos);
    insn->dst = dst;
    insn->lhs = src;
    insn->size = field->size;
    ir_define(l->prog, dst);
  }

  {
    ir_value *base = ir_new_value(l->prog, sema_type_int, call);
    ir_insn *insn = ir_emit(l->prog, IR_EMIT, call->pos);

    base->loc_kind = IR_LOC_STACK;
    base->offset = (int16_t)(RECORD_HEADER_SIZE + record->size);
    base->is_record = true;

    insn->lhs = base;
    insn->size = RECORD_HEADER_SIZE + record->size;
    ir_use(l->prog, base);
  }
}

/*
 * A counted loop over `start..end`, with the end exclusive as in bpftrace:
 * `for (i : 0..3)` runs for 0, 1 and 2. The body is emitted once and the back
 * edge jumps to the test, so the kernel sees a bounded loop:
 *
 *   i = start
 *   Lcheck: cond = i >= end ; if !cond goto Lend
 *           body
 *           i = i + 1 ; goto Lcheck
 *   Lend:
 *
 * The verifier proves termination from the trip count, so `end` has to be a
 * value it can bound; a bound read from a map may be rejected at load time.
 */
static void lower_for(lower *l, const node_t *stmt) {
  const node_t *var_node = stmt->for_loop.var;
  const node_t *item;
  sema_symbol *symbol;
  ir_value *var, *bound, *cond, *one;
  int check_label, end_label;
  ir_insn *insn;

  if (stmt->for_loop.iterable)
    return; /* semantic analysis already rejected the iterable */

  symbol = sema_scope_lookup(l->scope, var_node->name);
  if (!symbol)
    return; /* semantic analysis already reported the variable */

  /*
   * The loop variable outlives one iteration and is both defined and read
   * around the back edge, so it always lives in its frame slot.
   */
  var = lower_symbol_value(l, var_node, symbol);
  var->needs_address = true;

  /* Evaluate both endpoints before assigning the reused loop variable. */
  ir_value *start = lower_expr(l, stmt->for_loop.start);
  bound = lower_expr(l, stmt->for_loop.end);
  lower_assign_value(l, var, start, stmt->pos);

  /* Semantic analysis rejects dynamic bounds for this bounded-loop backend. */
  if (bound->loc_kind != IR_LOC_IMM)
    return;

  check_label = ir_new_label(l->prog);
  end_label = ir_new_label(l->prog);

  insn = ir_emit(l->prog, IR_LABEL, stmt->pos);
  insn->imm = check_label;

  /* `cond` is materialised per iteration; the values are signed 64-bit. */
  cond = ir_new_value(l->prog, sema_type_int, NULL);
  ir_use(l->prog, var);
  ir_use(l->prog, bound);

  insn = ir_emit(l->prog, IR_CMP, stmt->pos);
  insn->dst = cond;
  insn->lhs = var;
  insn->rhs = bound;
  insn->imm = BPF_JSLT;
  ir_define(l->prog, cond);

  ir_use(l->prog, cond);

  insn = ir_emit(l->prog, IR_JMP_FALSE, stmt->pos);
  insn->lhs = cond;
  insn->imm = end_label;

  l->loop_depth++;
  LIST_FOR_EACH(item, stmt->for_loop.stmts) {
    lower_stmt(l, item);
  }
  l->loop_depth--;

  one = ir_new_imm(l->prog, 1);
  ir_use(l->prog, var);
  ir_use(l->prog, one);

  insn = ir_emit(l->prog, IR_ALU, stmt->pos);
  insn->dst = var;
  insn->lhs = var;
  insn->rhs = one;
  insn->imm = BPF_ADD;
  ir_define(l->prog, var);

  insn = ir_emit(l->prog, IR_JMP, stmt->pos);
  insn->imm = check_label;

  insn = ir_emit(l->prog, IR_LABEL, stmt->pos);
  insn->imm = end_label;
}

static void lower_stmt(lower *l, const node_t *stmt) {
  ir_insn *insn;

  switch (stmt->type) {
  case NODE_DEC:
  case NODE_ASSIGN:
    lower_declaration(l, stmt);
    break;
  case NODE_CALL:
    if (strcmp(stmt->name, "out") == 0 || strcmp(stmt->name, "printf") == 0) {
      lower_output(l, stmt);
    } else {
      (void)lower_expr(l, stmt);
    }
    break;
  case NODE_IF: {
    ir_value *cond = lower_expr(l, stmt->iff.cond);
    int else_label = ir_new_label(l->prog);
    int end_label = ir_new_label(l->prog);
    const node_t *item;

    ir_use(l->prog, cond);

    insn = ir_emit(l->prog, IR_JMP_FALSE, stmt->pos);
    insn->lhs = cond;
    insn->imm = stmt->iff.els ? else_label : end_label;

    LIST_FOR_EACH(item, stmt->iff.then) {
      lower_stmt(l, item);
    }

    if (stmt->iff.els) {
      insn = ir_emit(l->prog, IR_JMP, stmt->pos);
      insn->imm = end_label;

      insn = ir_emit(l->prog, IR_LABEL, stmt->pos);
      insn->imm = else_label;

      LIST_FOR_EACH(item, stmt->iff.els) {
        lower_stmt(l, item);
      }
    }

    insn = ir_emit(l->prog, IR_LABEL, stmt->pos);
    insn->imm = end_label;
    break;
  }
  case NODE_FOR:
    lower_for(l, stmt);
    break;
  case NODE_EXPR:
    if (stmt->expr.opcode == OP_METHOD) {
      /*
       * An aggregation evaluates its key once and shares it between the
       * lookup and the update, otherwise comm() would be read twice into
       * different slots.
       */
      const node_t *map_node = stmt->expr.left;
      sema_map *decl = sema_find_map(l->ctx, map_node->name);
      ir_value *key;
      ir_value *current;
      ir_value *one;
      ir_value *next;

      if (!decl)
        break; /* sema already reported the unknown map */

      if (decl->aggregation == SEMA_AGG_HIST) {
        /* A histogram keys on the log2 bucket of the value, not the value. */
        ir_value *bucket = lower_histogram_bucket(
            l, lower_expr(l, map_node->map.args), stmt->pos);

        key = lower_addressable(l, bucket, sema_type_int, stmt->pos);
      } else {
        key = lower_addressable(l, lower_expr(l, map_node->map.args), decl->key,
                                stmt->pos);
      }
      current = lower_map_read(l, map_node, key);
      one = ir_new_imm(l->prog, 1);
      next = ir_new_value(l->prog, decl->value, stmt);
      next->needs_address = true;

      ir_use(l->prog, current);
      ir_use(l->prog, one);

      insn = ir_emit(l->prog, IR_ALU, stmt->pos);
      insn->dst = next;
      insn->lhs = current;
      insn->rhs = one;
      insn->imm = 0x00; /* BPF_ADD */
      ir_define(l->prog, next);

      ir_use(l->prog, key);
      ir_use(l->prog, next);
      insn = ir_emit(l->prog, IR_MAP_UPDATE, stmt->pos);
      insn->lhs = key;
      insn->rhs = next;
      insn->map = ir_program_map(l->prog, decl);
      break;
    }
    (void)lower_expr(l, stmt);
    break;
  default:
    break;
  }
}

/* Lowers the probe at `probe_index` among all probes of the program. */
void ir_lower_indexed(ir_program *prog, sema_ctx *ctx, size_t probe_index) {
  lower l = {.prog = prog, .ctx = ctx};
  const node_t *stmt;

  l.scope = probe_index < ctx->scope_count ? ctx->scopes[probe_index] : NULL;

  LIST_FOR_EACH(stmt, prog->probe->probe.stmts) {
    lower_stmt(&l, stmt);
  }

  ir_emit(prog, IR_EXIT, prog->probe->pos);
}

void ir_lower(ir_program *prog, sema_ctx *ctx) {
  ir_lower_indexed(prog, ctx, 0);
}
