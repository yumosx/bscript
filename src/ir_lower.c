#include <stdlib.h>
#include <string.h>

#include "ir.h"
#include "log.h"
#include "memory.h"

/*
 * Lowering: typed AST -> linear three-address IR.
 *
 * Every expression produces an ir_value. Constants become IR_LOC_IMM so they
 * never consume a register or a stack slot. Aggregates always live on the
 * stack; only 8-byte scalars are register candidates.
 */

typedef struct lower {
  ir_program *prog;
  sema_ctx *ctx;
  sema_scope *scope;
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
  return ir_new_imm(l->prog, (int32_t)node->integer);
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
  ir_use(l->prog, value);
  return value;
}

static ir_value *lower_call(lower *l, const node_t *node) {
  ir_value *dst = lower_temp(l, node);
  ir_insn *insn = ir_emit(l->prog, IR_HELPER, node->pos);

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
    insn->imm = 16; /* BPF_FUNC_get_current_comm */
    insn->size = node->type == NODE_CALL ? 16 : 16;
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

static int jmp_op(int opcode) {
  switch (opcode) {
  case OP_EQ:
    return 0x10; /* BPF_JEQ */
  case OP_GT:
    return 0x20; /* BPF_JGT */
  case OP_GE:
    return 0x30; /* BPF_JGE */
  case OP_LT:
    return 0xa0; /* BPF_JLT */
  case OP_LE:
    return 0xb0; /* BPF_JLE */
  default:
    return 0x10;
  }
}

static bool is_comparison(int opcode) {
  return opcode == OP_EQ || opcode == OP_LT || opcode == OP_LE ||
         opcode == OP_GT || opcode == OP_GE;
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
    int32_t a = left->imm, b = right->imm, result = 0;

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

static ir_value *lower_map_ref(lower *l, const node_t *node) {
  sema_map *decl = sema_find_map(l->ctx, node->name);
  ir_value *key = lower_expr(l, node->map.args);
  ir_value *dst = lower_temp(l, node);
  ir_insn *insn;

  ir_use(l->prog, key);

  insn = ir_emit(l->prog, IR_MAP_LOOKUP, node->pos);
  insn->dst = dst;
  insn->lhs = key;
  insn->map = ir_program_map(l->prog, decl);
  ir_define(l->prog, dst);
  return dst;
}

/* Looks up a map using an already-lowered key. */
static ir_value *lower_map_lookup_with_key(lower *l, const node_t *node,
                                           ir_value *key) {
  sema_map *decl = sema_find_map(l->ctx, node->name);
  ir_value *dst = lower_temp(l, node);
  ir_insn *insn;

  ir_use(l->prog, key);

  insn = ir_emit(l->prog, IR_MAP_LOOKUP, node->pos);
  insn->dst = dst;
  insn->lhs = key;
  insn->map = ir_program_map(l->prog, decl);
  ir_define(l->prog, dst);
  return dst;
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
    return lower_temp(l, node); /* pointer value, resolved in emission */
  case NODE_EXPR:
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
    ir_value *key = lower_expr(l, target->map.args);
    ir_insn *insn;

    ir_use(l->prog, key);
    ir_use(l->prog, src);

    insn = ir_emit(l->prog, IR_MAP_UPDATE, stmt->pos);
    insn->lhs = key;
    insn->rhs = src;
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
  case NODE_UNROLL: {
    size_t i;
    const node_t *item;

    for (i = 0; i < stmt->unroll.count; i++) {
      LIST_FOR_EACH(item, stmt->unroll.stmts) {
        lower_stmt(l, item);
      }
    }
    break;
  }
  case NODE_EXPR:
    if (stmt->expr.opcode == OP_METHOD) {
      /*
       * count(): the key is evaluated once and shared by the lookup and the
       * update, otherwise comm() would be read twice into different slots.
       */
      const node_t *map_node = stmt->expr.left;
      ir_value *key = lower_expr(l, map_node->map.args);
      ir_value *current = lower_map_lookup_with_key(l, map_node, key);
      ir_value *one = ir_new_imm(l->prog, 1);
      ir_value *next = lower_temp(l, stmt);
      sema_map *decl = sema_find_map(l->ctx, map_node->name);

      ir_use(l->prog, current);
      ir_use(l->prog, one);

      insn = ir_emit(l->prog, IR_ALU, stmt->pos);
      insn->dst = next;
      insn->lhs = current;
      insn->rhs = one;
      insn->imm = 0x00; /* BPF_ADD */
      ir_define(l->prog, next);

      ir_use(l->prog, key);
      insn = ir_emit(l->prog, IR_MAP_UPDATE, stmt->pos);
      insn->lhs = key;
      insn->rhs = next;
      insn->map = ir_program_map(l->prog, decl);
      ir_use(l->prog, next);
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
