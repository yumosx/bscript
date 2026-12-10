#ifndef BSCRIPT_IR_H
#define BSCRIPT_IR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "ast.h"
#include "bpf_program.h"
#include "sema.h"

/*
 * Linear three-address IR for one probe.
 *
 * There is no SSA and no general CFG: the only backward jump is the back edge
 * of a counted for loop, whose loop variable and body-side variables are pinned
 * to the frame, so a value's live range is still [def_index, last_use] over a
 * linear instruction sequence. See docs/ir-design.md.
 */

typedef enum ir_loc_kind {
  IR_LOC_NONE = 0, /* not allocated yet */
  IR_LOC_IMM,      /* constant, embedded in the instruction */
  IR_LOC_REG,      /* physical register, R6-R9 */
  IR_LOC_STACK,    /* r10 + offset */
} ir_loc_kind;

typedef struct ir_value {
  sema_type type;
  ir_loc_kind loc_kind;
  int64_t imm;    /* IR_LOC_IMM */
  uint8_t reg;    /* IR_LOC_REG */
  int16_t offset; /* IR_LOC_STACK, negative */

  const node_t *origin; /* AST node this value came from, may be NULL */
  const char *name;     /* variable name, borrowed; NULL for temporaries */
  int def_index;        /* defining instruction, -1 when not computed yet */
  int last_use;         /* last reading instruction */

  /*
   * Set for out() record fields: `offset` is record-relative until the
   * allocator translates it into a frame offset in the staging area.
   */
  bool is_record;

  /*
   * The value must live in memory because a helper takes its address (map
   * key, map value, map lookup result). Such values always get a frame slot,
   * even when they are constants, and the lowering writes them there. See
   * docs/ir-design.md.
   */
  bool needs_address;
} ir_value;

typedef enum ir_op {
  /* data movement */
  IR_LOAD_IMM,     /* dst = imm */
  IR_MOV,          /* dst = lhs */
  IR_LOAD_CTX,     /* dst = *(ctx + imm), size bytes */
  IR_LOAD_CTX_STR, /* dst = string at ctx + imm, inline or via pointer */
  IR_STORE,        /* *(r10 + dst.offset) = lhs, size bytes */
  IR_STORE_IMM,    /* *(r10 + dst.offset) = imm (record header) */
  IR_LOAD,         /* dst = *(r10 + lhs.offset), size bytes */
  IR_LOAD_STR,     /* copy a string literal to dst's stack slot */
  IR_PROBE_READ,   /* read size bytes from kernel address lhs into dst */

  /* arithmetic and comparison */
  IR_ALU,    /* dst = lhs op rhs, imm holds the BPF_ALU op */
  IR_CMP,    /* dst = (lhs op rhs) ? 1 : 0, imm holds the BPF_JMP op */
  IR_STRCMP, /* dst = strcmp(lhs, rhs), at most size bytes, see ir_emit.c */

  /* control flow */
  IR_LABEL,     /* imm = label id */
  IR_JMP,       /* imm = label id */
  IR_JMP_FALSE, /* if lhs == 0 goto imm */
  IR_EXIT,      /* return 0 */

  /* eBPF specifics */
  IR_HELPER,     /* imm = helper id, dst = return value */
  IR_MAP_LOOKUP, /* dst = value pointer or NULL; lhs = key */
  IR_MAP_UPDATE, /* lhs = key, rhs = value */
  IR_EMIT,       /* perf output of the record at lhs */
} ir_op;

typedef struct ir_map {
  const sema_map *decl;
  int fd;            /* filled by the runtime builder, -1 until then */
  size_t key_size;   /* kernel key size, which a histogram overrides */
  size_t value_size; /* kernel value size, always aligned to 8 */
  bool percpu;       /* the kernel keeps one value slot per CPU */
} ir_map;

typedef struct ir_insn {
  ir_op op;
  ir_value *dst;
  ir_value *lhs;
  ir_value *rhs;
  ir_map *map;
  int64_t imm;

  uint32_t size;
  unsigned string_storage; /* string fields: 1 = inline, 2 = pointer */
  const char *str;         /* IR_LOAD_STR payload, borrowed */
  source_pos_t pos;
} ir_insn;

typedef struct ir_program {
  const node_t *probe;

  ir_insn *insns;
  size_t count;
  size_t capacity;

  ir_value **values;
  size_t value_count;
  size_t value_capacity;

  ir_map **maps; /* maps referenced by this probe */
  size_t map_count;
  size_t map_capacity;

  int16_t stack_used;
  int next_label;
} ir_program;

ir_program *ir_program_create(const node_t *probe);
void ir_program_destroy(ir_program *prog);

/* Lowering: typed AST -> linear IR. */
void ir_lower(ir_program *prog, sema_ctx *ctx);
void ir_lower_indexed(ir_program *prog, sema_ctx *ctx, size_t probe_index);

/* Construction helpers shared with the allocator and tests. */
ir_value *ir_new_value(ir_program *prog, sema_type type, const node_t *origin);
ir_value *ir_new_imm(ir_program *prog, int64_t imm);
ir_insn *ir_emit(ir_program *prog, ir_op op, source_pos_t pos);
void ir_use(ir_program *prog, ir_value *value);
void ir_define(ir_program *prog, ir_value *value);
ir_map *ir_program_map(ir_program *prog, const sema_map *decl);
int ir_new_label(ir_program *prog);

/* Frame layout and linear-scan register allocation. */
void ir_allocate(ir_program *prog);

/* Debug rendering used by tests and by --dump-ir. */
void ir_dump(const ir_program *prog, FILE *stream);

/* Emits the probe as eBPF instructions; ring_fd is the ring buffer map. */
void ir_emit_program(ebpf_t *code, const ir_program *prog, int ring_fd);

#endif
