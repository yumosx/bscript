#include "ast.h"

#include <stdlib.h>

#include "memory.h"

node_t *node_new(node_type t) {
  node_t *n = xcalloc(1, sizeof(*n));

  n->type = t;
  return n;
}

node_t *node_var_new(char *name) {
  node_t *n = node_new(NODE_VAR);

  n->name = name;
  return n;
}

node_t *node_str_new(char *str) {
  node_t *n = node_new(NODE_STR);

  n->name = str;
  return n;
}

node_t *node_int_new(int64_t integer) {
  node_t *n = node_new(NODE_INT);

  n->integer = integer;
  return n;
}

node_t *node_call_new(char *name, node_t *args) {
  node_t *n = node_new(NODE_CALL);

  n->name = name;
  n->call.args = args;
  return n;
}

node_t *node_map_new(char *name, node_t *args) {
  node_t *n = node_new(NODE_MAP);

  n->name = name;
  n->map.args = args;
  return n;
}

node_t *node_expr_new(int opcode, node_t *left, node_t *right) {
  node_t *n = node_new(NODE_EXPR);

  n->expr.opcode = opcode;
  n->expr.left = left;
  n->expr.right = right;

  return n;
}

node_t *node_assign_new(node_t *left, node_t *expr) {
  node_t *n = node_new(NODE_ASSIGN);

  n->assign.op = OP_MOV;
  n->assign.lval = left;
  n->assign.expr = expr;

  return n;
}

node_t *node_rec_new(node_t *args) {
  node_t *n = node_new(NODE_REC);

  n->rec.args = args;
  return n;
}

node_t *node_if_new(node_t *cond, node_t *then, node_t *els) {
  node_t *n = node_new(NODE_IF);

  n->iff.cond = cond;
  n->iff.then = then;
  n->iff.els = els;

  return n;
}

node_t *node_unroll_new(size_t count, node_t *stmts) {
  node_t *n = node_new(NODE_UNROLL);

  n->unroll.count = count;
  n->unroll.stmts = stmts;

  return n;
}

node_t *node_for_new(node_t *var, node_t *start, node_t *end, node_t *iterable,
                     node_t *stmts) {
  node_t *n = node_new(NODE_FOR);

  n->for_loop.var = var;
  n->for_loop.start = start;
  n->for_loop.end = end;
  n->for_loop.iterable = iterable;
  n->for_loop.stmts = stmts;

  return n;
}

node_t *node_cast_new(char *name, char *value) {
  node_t *n = node_new(NODE_CAST);

  n->cast.name = name;
  n->cast.value = value;
  return n;
}

node_t *node_dec_new(node_t *var, node_t *expr) {
  node_t *n = node_new(NODE_DEC);

  n->dec.var = var;
  n->dec.expr = expr;

  return n;
}

node_t *node_probe_new(char *name, node_t *stmts) {
  node_t *n = node_new(NODE_PROBE);

  n->probe.name = name;
  n->probe.stmts = stmts;

  return n;
}

node_t *node_kprobe_new(char *name, node_t *stmts) {
  node_t *n = node_new(NODE_KPROBE);

  n->probe.name = name;
  n->probe.stmts = stmts;

  return n;
}

node_t *node_test_new(char *name, node_t *stmts) {
  node_t *n = node_new(NODE_TEST);

  n->probe.name = name;
  n->probe.stmts = stmts;

  return n;
}

node_t *node_map_decl_new(char *name, char *kind, char *key_type,
                          char *value_type, source_pos_t pos) {
  node_t *n = node_new(NODE_MAP_DECL);

  n->name = name;
  n->map_decl.kind = kind;
  n->map_decl.key_type = key_type;
  n->map_decl.value_type = value_type;
  n->map_decl.pos = pos;
  return n;
}

void free_node_list(node_t *node) {
  node_t *next;

  for (; node; node = next) {
    next = node->next;
    node->next = NULL;
    free_node(node);
  }
}

void free_node(node_t *node) {
  if (!node)
    return;

  switch (node->type) {
  case NODE_PROBE:
  case NODE_KPROBE:
  case NODE_TEST:
    free(node->probe.name);
    free_node_list(node->probe.stmts);
    break;
  case NODE_IF:
    free_node_list(node->iff.cond);
    free_node_list(node->iff.then);
    free_node_list(node->iff.els);
    break;
  case NODE_UNROLL:
    free_node_list(node->unroll.stmts);
    break;
  case NODE_FOR:
    free_node_list(node->for_loop.var);
    free_node_list(node->for_loop.start);
    free_node_list(node->for_loop.end);
    free_node_list(node->for_loop.iterable);
    free_node_list(node->for_loop.stmts);
    break;
  case NODE_DEC:
    free_node_list(node->dec.var);
    free_node_list(node->dec.expr);
    break;
  case NODE_ASSIGN:
    free_node_list(node->assign.lval);
    free_node_list(node->assign.expr);
    break;
  case NODE_EXPR:
    free_node_list(node->expr.left);
    free_node_list(node->expr.right);
    break;
  case NODE_CALL:
    free(node->name);
    free_node_list(node->call.args);
    break;
  case NODE_MAP:
    free(node->name);
    free_node_list(node->map.args);
    break;
  case NODE_MAP_DECL:
    free(node->name);
    free(node->map_decl.kind);
    free(node->map_decl.key_type);
    free(node->map_decl.value_type);
    break;
  case NODE_REC:
    free_node_list(node->rec.args);
    break;
  case NODE_CAST:
    free(node->cast.name);
    free(node->cast.value);
    break;
  case NODE_VAR:
  case NODE_STR:
    free(node->name);
    break;
  default:
    break;
  }

  free(node);
}
