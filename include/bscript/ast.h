#ifndef BSCRIPT_AST_H
#define BSCRIPT_AST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "lexer.h"
#include "op.h"

/*
 * Abstract syntax tree for bscript sources.
 *
 * Ownership
 * ---------
 * - Nodes are created only through the node_*_new() constructors. A constructor
 *   returns a zeroed node, so `name`, `next`, `parent` and `annot` are always
 *   defined and semantic analysis never observes uninitialized memory.
 * - A constructor owns the strings and child nodes passed to it.
 * - `next` links the elements of one list (statements, call arguments, map
 *   keys, record fields). A constructed node always has `next == NULL`.
 * - free_node() frees a subtree including the node itself, free_node_list()
 *   frees the whole `next` list.
 *
 * Payload per node type
 * ---------------------
 *   NODE_SCRIPT                      unused
 *   NODE_PROBE, NODE_KPROBE,         probe.name, probe.stmts, probe.traceid
 *   NODE_TEST
 *   NODE_IF                          iff.cond, iff.then, iff.els
 *   NODE_UNROLL                      unroll.count, unroll.stmts
 *   NODE_FOR                         for_loop.var, for_loop.start,
 *                                    for_loop.end, for_loop.iterable,
 *                                    for_loop.stmts
 *   NODE_DEC                         dec.var, dec.expr
 *   NODE_EXPR                        expr.opcode, expr.left, expr.right
 *   NODE_ASSIGN                      assign.op, assign.lval, assign.expr
 *   NODE_CALL                        name, call.args
 *   NODE_MAP                         name, map.args
 *   NODE_REC                         rec.args
 *   NODE_CAST                        cast.name, cast.value
 *   NODE_VAR, NODE_STR               name
 *   NODE_INT                         integer
 *   NODE_MAP_DECL                    name, map_decl.kind, map_decl.key_type,
 *                                    map_decl.value_type, map_decl.pos
 *
 * NODE_SCRIPT, NODE_PROBE_PRED, NODE_PREFIX_EXPR, NODE_LOGAND and NODE_LOGOR
 * are reserved for later stages; the current parser never produces them.
 */

typedef enum node_type {
  NODE_SCRIPT,
  NODE_PROBE,
  NODE_KPROBE,
  NODE_TEST,
  NODE_PROBE_PRED,
  NODE_IF,
  NODE_UNROLL,
  NODE_FOR,
  NODE_PREFIX_EXPR,
  NODE_EXPR,
  NODE_LOGAND,
  NODE_LOGOR,
  NODE_DEC,
  NODE_VAR,
  NODE_MAP,
  NODE_REC,
  NODE_ASSIGN,
  NODE_CALL,
  NODE_STR,
  NODE_INT,
  NODE_CAST,
  NODE_MAP_DECL,
} node_type;

typedef struct node_t node_t;

typedef struct probe_t {
  char *name;
  int traceid;
  node_t *stmts;
} probe_t;

typedef struct call_t {
  node_t *args;
} call_t;

typedef struct infix_t {
  int opcode;
  node_t *left, *right;
} infix_t;

typedef struct prefix_t {
  int opcode;
  node_t *right;
} prefix_t;

typedef struct assign_t {
  op_t op;
  node_t *lval, *expr;
} assign_t;

typedef struct map_t {
  node_t *args;
} map_t;

typedef struct rec_t {
  node_t *args;
} rec_t;

typedef struct iff_t {
  node_t *cond;
  node_t *then;
  node_t *els;
} iff_t;

typedef struct unroll_t {
  size_t count;
  node_t *stmts;
} unroll_t;

/*
 * A counted loop. The parser fills either the range (`start..end`) or a single
 * iterable expression; the two are mutually exclusive, so exactly one of
 * `iterable` and `start` is non-NULL. `var` is the NODE_VAR loop variable.
 */
typedef struct for_loop_t {
  node_t *var;
  node_t *start;
  node_t *end;
  node_t *iterable;
  node_t *stmts;
} for_loop_t;

typedef struct dec_t {
  node_t *var;
  node_t *expr;
} dec_t;

/*
 * A top-level map declaration: `map enter: str[int];` or `... @array;`.
 * The parser keeps the type names verbatim; semantic analysis resolves them.
 */
typedef struct map_decl_t {
  char *kind;
  char *key_type;
  char *value_type;
  source_pos_t pos;
} map_decl_t;

typedef enum loc_t {
  LOC_NOWHERE,
  LOC_REG,
  LOC_STACK,
} loc_t;

typedef enum type_t {
  TYPE_SCRIPT,
  TYPE_PROBE,
  TYPE_KPROBE,
  TYPE_TEST,
  TYPE_PROBE_PRED,
  TYPE_IF,
  TYPE_UNROLL,
  TYPE_PREFIX_EXPR,
  TYPE_EXPR,
  TYPE_LOGAND,
  TYPE_LOGOR,
  TYPE_DEC,
  TYPE_VAR,
  TYPE_MAP,
  TYPE_REC,
  TYPE_ASSIGN,
  TYPE_CALL,
  TYPE_STR,
  TYPE_CAST,
  TYPE_INT,
  TYPE_MAP_METHOD,
  TYPE_NULL,
} type_t;

typedef struct annot_t {
  type_t type;
  int mapid;
  int isarg;
  size_t ksize;
  ssize_t size;
  size_t offs;

  loc_t loc;
  ssize_t addr;
} annot_t;

typedef struct cast_t {
  char *name, *value;
} cast_t;

struct node_t {
  char *name;
  node_type type;
  node_t *parent, *next;
  source_pos_t pos; /* first token of the construct, for diagnostics */

  union {
    probe_t probe;
    infix_t expr;
    prefix_t pexpr;
    dec_t dec;
    iff_t iff;
    unroll_t unroll;
    for_loop_t for_loop;
    call_t call;
    map_t map;
    rec_t rec;
    cast_t cast;
    assign_t assign;
    map_decl_t map_decl;
    int64_t integer;
  };

  annot_t annot;
};

extern node_t *node_new(node_type t);
extern node_t *node_probe_new(char *name, node_t *stmts);
extern node_t *node_kprobe_new(char *name, node_t *stmts);
extern node_t *node_test_new(char *name, node_t *stmts);
extern node_t *node_var_new(char *name);
extern node_t *node_int_new(int64_t integer);
extern node_t *node_str_new(char *str);
extern node_t *node_call_new(char *name, node_t *args);
extern node_t *node_map_new(char *name, node_t *args);
extern node_t *node_expr_new(int opcode, node_t *left, node_t *right);
extern node_t *node_if_new(node_t *cond, node_t *then, node_t *els);
extern node_t *node_unroll_new(size_t count, node_t *stmts);
extern node_t *node_for_new(node_t *var, node_t *start, node_t *end,
                            node_t *iterable, node_t *stmts);
extern node_t *node_rec_new(node_t *args);
extern node_t *node_assign_new(node_t *left, node_t *expr);
extern node_t *node_dec_new(node_t *var, node_t *expr);
extern node_t *node_cast_new(char *name, char *value);
extern node_t *node_map_decl_new(char *name, char *kind, char *key_type,
                                 char *value_type, source_pos_t pos);

extern void free_node(node_t *node);
extern void free_node_list(node_t *node);

#endif
