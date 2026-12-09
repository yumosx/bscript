#include <stdlib.h>
#include <string.h>

#include "lexer.h"
#include "parser.h"
#include "sema.h"
#include "test_framework.h"

/*
 * Unit tests for the parser. Each test inspects one detail of the produced
 * tree; whole-script coverage lives in test_parser_integration.c.
 */

static node_t *parse_source(const char *source) {
  lexer_t *lexer = lexer_init((char *)source);
  parser_t *parser = parser_init(lexer);
  node_t *node = parse_program(parser);

  parser_destroy(parser);
  return node;
}

void test_syscall_probe(test_suite_t *suite) {
  node_t *node = parse_source("probe syscalls:sys_enter_execve {"
                              " out(\"%s\\n\", comm()); }");

  ASSERT_NOT_NULL(node);
  ASSERT_EQ(NODE_PROBE, node->type);
  ASSERT_STR_EQ("syscalls/sys_enter_execve", node->probe.name);
  ASSERT_NOT_NULL(node->probe.stmts);
  ASSERT_EQ(NODE_CALL, node->probe.stmts->type);
  ASSERT_STR_EQ("out", node->probe.stmts->name);
  ASSERT_NULL(node->next);
  free_node_list(node);
}

void test_tracepoint_category(test_suite_t *suite) {
  node_t *node = parse_source("probe net:net_dev_start_xmit { }");

  ASSERT_NOT_NULL(node);
  ASSERT_EQ(NODE_PROBE, node->type);
  ASSERT_STR_EQ("net/net_dev_start_xmit", node->probe.name);
  free_node_list(node);
}

void test_probe_category_is_verbatim(test_suite_t *suite) {
  node_t *head = parse_source("probe syscall:sys_enter_execve { }"
                              "probe Syscalls:x { }"
                              "probe custom_category:custom_event { }");
  node_t *node = head;

  /* No alias, no case folding, no completion: the script text is the name. */
  ASSERT_STR_EQ("syscall/sys_enter_execve", node->probe.name);

  node = node->next;
  ASSERT_STR_EQ("Syscalls/x", node->probe.name);

  node = node->next;
  ASSERT_STR_EQ("custom_category/custom_event", node->probe.name);
  ASSERT_NULL(node->next);

  free_node_list(head);
}

void test_map_declaration(test_suite_t *suite) {
  node_t *head = parse_source("map enter: str[int];"
                              "map curfreq: int[int] @array;"
                              "probe p:e { enter[pid()] = args->filename; }");
  node_t *node = head;

  ASSERT_NOT_NULL(node);
  ASSERT_EQ(NODE_MAP_DECL, node->type);
  ASSERT_STR_EQ("enter", node->name);
  ASSERT_STR_EQ("hash", node->map_decl.kind);
  ASSERT_STR_EQ("int", node->map_decl.key_type);
  ASSERT_STR_EQ("str", node->map_decl.value_type);
  ASSERT_EQ(1, node->map_decl.pos.line);
  ASSERT_EQ(1, node->map_decl.pos.column);

  node = node->next;
  ASSERT_EQ(NODE_MAP_DECL, node->type);
  ASSERT_STR_EQ("curfreq", node->name);
  ASSERT_STR_EQ("array", node->map_decl.kind);
  ASSERT_STR_EQ("int", node->map_decl.value_type);
  ASSERT_EQ(1, node->map_decl.pos.line);
  ASSERT_EQ(21, node->map_decl.pos.column);

  node = node->next;
  ASSERT_EQ(NODE_PROBE, node->type);
  /* A map is declared at top level, so storing into it is an assignment. */
  ASSERT_EQ(NODE_ASSIGN, node->probe.stmts->type);
  ASSERT_EQ(NODE_MAP, node->probe.stmts->assign.lval->type);
  ASSERT_STR_EQ("enter", node->probe.stmts->assign.lval->name);
  ASSERT_NULL(node->next);

  free_node_list(head);
}

/* `map` stays a usable identifier when no identifier follows it. */
void test_map_is_not_a_keyword(test_suite_t *suite) {
  node_t *head = parse_source("probe p:e { map := 1; map[1] = 2; }");
  node_t *stmts;

  ASSERT_NOT_NULL(head);
  stmts = head->probe.stmts;
  ASSERT_EQ(NODE_DEC, stmts->type);
  ASSERT_STR_EQ("map", stmts->dec.var->name);

  stmts = stmts->next;
  ASSERT_EQ(NODE_ASSIGN, stmts->type);
  ASSERT_EQ(NODE_MAP, stmts->assign.lval->type);
  ASSERT_STR_EQ("map", stmts->assign.lval->name);

  free_node_list(head);
}

void test_map_declaration_errors(test_suite_t *suite) {
  lexer_t *lexer;
  parser_t *parser;
  node_t *node;

  lexer = lexer_init("map enter str[int];");
  parser = parser_init(lexer);
  node = parse_program(parser);
  ASSERT_NULL(node);
  ASSERT_TRUE(strstr(parser_error(parser), "Colon") != NULL);
  parser_destroy(parser);

  lexer = lexer_init("map enter: str int];");
  parser = parser_init(lexer);
  node = parse_program(parser);
  ASSERT_NULL(node);
  ASSERT_TRUE(strstr(parser_error(parser), "Left Bracket") != NULL);
  parser_destroy(parser);

  lexer = lexer_init("map enter: str[int]");
  parser = parser_init(lexer);
  node = parse_program(parser);
  ASSERT_NULL(node);
  ASSERT_TRUE(strstr(parser_error(parser), "Semicolon") != NULL);
  parser_destroy(parser);

  lexer = lexer_init("map enter: str[int] @;");
  parser = parser_init(lexer);
  node = parse_program(parser);
  ASSERT_NULL(node);
  ASSERT_TRUE(strstr(parser_error(parser), "Ident") != NULL);
  parser_destroy(parser);

  /* A declaration is a top-level item, not a statement. */
  lexer = lexer_init("probe p:e { map enter: str[int]; }");
  parser = parser_init(lexer);
  node = parse_program(parser);
  ASSERT_NULL(node);
  ASSERT_NOT_NULL(parser_error(parser));
  parser_destroy(parser);
}

void test_kprobe(test_suite_t *suite) {
  node_t *node = parse_source("kprobe dev_queue_xmit { }");

  ASSERT_NOT_NULL(node);
  ASSERT_EQ(NODE_KPROBE, node->type);
  ASSERT_STR_EQ("dev_queue_xmit", node->probe.name);
  free_node_list(node);
}

void test_mixed_probes_and_begin(test_suite_t *suite) {
  node_t *head = parse_source("BEGIN { }"
                              "probe syscalls:sys_enter_execve { }"
                              "kprobe dev_queue_xmit { }"
                              "probe exceptions:page_fault_user { }"
                              "END { }");
  node_t *node = head;

  ASSERT_EQ(NODE_TEST, node->type);
  ASSERT_STR_EQ("BEGIN", node->probe.name);

  node = node->next;
  ASSERT_EQ(NODE_PROBE, node->type);
  ASSERT_STR_EQ("syscalls/sys_enter_execve", node->probe.name);

  node = node->next;
  ASSERT_EQ(NODE_KPROBE, node->type);
  ASSERT_STR_EQ("dev_queue_xmit", node->probe.name);

  node = node->next;
  ASSERT_EQ(NODE_PROBE, node->type);
  ASSERT_STR_EQ("exceptions/page_fault_user", node->probe.name);

  node = node->next;
  ASSERT_EQ(NODE_TEST, node->type);
  ASSERT_STR_EQ("END", node->probe.name);
  ASSERT_NULL(node->next);

  free_node_list(head);
}

void test_empty_probe(test_suite_t *suite) {
  node_t *node = parse_source("probe syscalls:sys_enter_execve { }");

  ASSERT_NULL(node->probe.stmts);
  free_node_list(node);
}

void test_integer_literal(test_suite_t *suite) {
  node_t *head = parse_source("probe p:e { a := 1234; }");
  node_t *dec = head->probe.stmts;

  ASSERT_EQ(NODE_DEC, dec->type);
  ASSERT_EQ(NODE_INT, dec->dec.expr->type);
  ASSERT_EQ(1234, dec->dec.expr->integer);
  free_node_list(head);
}

void test_string_literal(test_suite_t *suite) {
  node_t *head = parse_source("probe p:e { out(\"%d\\n\"); }");
  node_t *call = head->probe.stmts;

  ASSERT_EQ(NODE_CALL, call->type);
  ASSERT_STR_EQ("%d\\n", call->call.args->name);
  ASSERT_NULL(call->call.args->next);
  free_node_list(head);
}

void test_declaration(test_suite_t *suite) {
  node_t *head = parse_source("probe p:e { len := args->len; }");
  node_t *dec = head->probe.stmts;

  ASSERT_EQ(NODE_DEC, dec->type);
  ASSERT_EQ(NODE_VAR, dec->dec.var->type);
  ASSERT_STR_EQ("len", dec->dec.var->name);
  ASSERT_EQ(NODE_EXPR, dec->dec.expr->type);
  ASSERT_EQ(OP_ACCESS, dec->dec.expr->expr.opcode);
  free_node_list(head);
}

void test_assignment(test_suite_t *suite) {
  node_t *head = parse_source("probe p:e { a = 1; }");
  node_t *assign = head->probe.stmts;

  ASSERT_EQ(NODE_ASSIGN, assign->type);
  ASSERT_EQ(OP_MOV, assign->assign.op);
  ASSERT_STR_EQ("a", assign->assign.lval->name);
  ASSERT_EQ(1, assign->assign.expr->integer);
  free_node_list(head);
}

void test_arithmetic_precedence(test_suite_t *suite) {
  node_t *head = parse_source("probe p:e { a := 1 + 2 * 3; }");
  node_t *expr = head->probe.stmts->dec.expr;

  ASSERT_EQ(OP_ADD, expr->expr.opcode);
  ASSERT_EQ(OP_MUL, expr->expr.right->expr.opcode);
  ASSERT_EQ(2, expr->expr.right->expr.left->integer);
  ASSERT_EQ(3, expr->expr.right->expr.right->integer);
  free_node_list(head);
}

void test_comparison_precedence(test_suite_t *suite) {
  node_t *head = parse_source("probe p:e { a := 1 + 2 >= 3; }");
  node_t *expr = head->probe.stmts->dec.expr;

  ASSERT_EQ(OP_GE, expr->expr.opcode);
  ASSERT_EQ(OP_ADD, expr->expr.left->expr.opcode);
  free_node_list(head);
}

void test_access_operator(test_suite_t *suite) {
  node_t *head = parse_source("probe p:e { a := args->ret + 1; }");
  node_t *expr = head->probe.stmts->dec.expr;

  ASSERT_EQ(OP_ADD, expr->expr.opcode);
  ASSERT_EQ(OP_ACCESS, expr->expr.left->expr.opcode);
  ASSERT_STR_EQ("args", expr->expr.left->expr.left->name);
  ASSERT_STR_EQ("ret", expr->expr.left->expr.right->name);
  free_node_list(head);
}

void test_map_method(test_suite_t *suite) {
  node_t *head = parse_source("probe p:e { map[comm()].count(); }");
  node_t *stmt = head->probe.stmts;

  ASSERT_EQ(NODE_EXPR, stmt->type);
  ASSERT_EQ(OP_METHOD, stmt->expr.opcode);
  ASSERT_EQ(NODE_MAP, stmt->expr.left->type);
  ASSERT_STR_EQ("map", stmt->expr.left->name);
  ASSERT_EQ(NODE_CALL, stmt->expr.left->map.args->type);
  ASSERT_STR_EQ("comm", stmt->expr.left->map.args->name);
  ASSERT_EQ(NODE_CALL, stmt->expr.right->type);
  ASSERT_STR_EQ("count", stmt->expr.right->name);
  ASSERT_NULL(stmt->expr.right->call.args);
  free_node_list(head);
}

void test_map_method_without_spaces(test_suite_t *suite) {
  node_t *head = parse_source("probe p:e{lat[comm(),pid()].hist();}");
  node_t *stmt = head->probe.stmts;

  ASSERT_EQ(OP_METHOD, stmt->expr.opcode);
  ASSERT_STR_EQ("lat", stmt->expr.left->name);
  ASSERT_STR_EQ("comm", stmt->expr.left->map.args->name);
  ASSERT_STR_EQ("pid", stmt->expr.left->map.args->next->name);
  ASSERT_STR_EQ("hist", stmt->expr.right->name);
  free_node_list(head);
}

void test_map_method_keeps_other_statements(test_suite_t *suite) {
  node_t *head = parse_source(
      "probe p:e { a := 1; map[comm()].count(); out(\"%d\", a); }");
  node_t *stmt = head->probe.stmts->next;

  ASSERT_EQ(OP_METHOD, stmt->expr.opcode);
  ASSERT_STR_EQ("map", stmt->expr.left->name);
  ASSERT_STR_EQ("out", stmt->next->name);
  free_node_list(head);
}

void test_map_store(test_suite_t *suite) {
  node_t *head = parse_source("probe p:e { enter[pid()] = args->filename; }");
  node_t *assign = head->probe.stmts;

  ASSERT_EQ(NODE_ASSIGN, assign->type);
  ASSERT_EQ(NODE_MAP, assign->assign.lval->type);
  ASSERT_STR_EQ("enter", assign->assign.lval->name);
  ASSERT_STR_EQ("pid", assign->assign.lval->map.args->name);
  ASSERT_EQ(OP_ACCESS, assign->assign.expr->expr.opcode);
  free_node_list(head);
}

/* `:=` declares a name; a map already has one, so it is rejected. */
void test_map_declare_operator_rejected(test_suite_t *suite) {
  node_t *head = parse_source("map m: int[int];\nprobe p:e { m[1] := 2; }");
  sema_ctx *ctx = sema_ctx_create();

  sema_analyze(ctx, head);
  ASSERT_TRUE(ctx->error_count >= 1);
  ASSERT_TRUE(strstr(ctx->diags[0].message, "already declared at top level") !=
              NULL);
  ASSERT_TRUE(strstr(ctx->diags[0].message, "use '='") != NULL);

  sema_ctx_destroy(ctx);
  free_node_list(head);
}

void test_map_lookup_argument(test_suite_t *suite) {
  node_t *head = parse_source("probe p:e { out(\"%s\", enter[pid()]); }");
  node_t *argument = head->probe.stmts->call.args->next;

  ASSERT_EQ(NODE_MAP, argument->type);
  ASSERT_STR_EQ("enter", argument->name);
  ASSERT_EQ(NODE_CALL, argument->map.args->type);
  ASSERT_NULL(argument->next);
  free_node_list(head);
}

void test_call_arguments(test_suite_t *suite) {
  node_t *head = parse_source("probe p:e { out(); }");
  node_t *call = head->probe.stmts;

  ASSERT_EQ(NODE_CALL, call->type);
  ASSERT_NULL(call->call.args);
  free_node_list(head);
}

void test_nested_call_arguments(test_suite_t *suite) {
  node_t *head =
      parse_source("probe p:e { out(\"%d %s\", pid(), cpu(), comm()); }");
  node_t *argument = head->probe.stmts->call.args;

  ASSERT_EQ(NODE_STR, argument->type);
  argument = argument->next;
  ASSERT_STR_EQ("pid", argument->name);
  argument = argument->next;
  ASSERT_STR_EQ("cpu", argument->name);
  argument = argument->next;
  ASSERT_STR_EQ("comm", argument->name);
  ASSERT_NULL(argument->next);
  free_node_list(head);
}

void test_if_statement(test_suite_t *suite) {
  node_t *head = parse_source("probe p:e { if (a == 1) { out(\"x\"); } }");
  node_t *node = head->probe.stmts;

  ASSERT_EQ(NODE_IF, node->type);
  ASSERT_EQ(OP_EQ, node->iff.cond->expr.opcode);
  ASSERT_NOT_NULL(node->iff.then);
  ASSERT_NULL(node->iff.els);
  free_node_list(head);
}

void test_if_else_statement(test_suite_t *suite) {
  node_t *head = parse_source("probe p:e {"
                              "  if (a == 1) { out(\"a\"); }"
                              "  else { out(\"b\"); }"
                              "}");
  node_t *node = head->probe.stmts;

  ASSERT_EQ(NODE_IF, node->type);
  ASSERT_STR_EQ("out", node->iff.then->name);
  ASSERT_STR_EQ("out", node->iff.els->name);
  ASSERT_STR_EQ("a", node->iff.then->call.args->name);
  ASSERT_STR_EQ("b", node->iff.els->call.args->name);
  free_node_list(head);
}

void test_else_if_chain(test_suite_t *suite) {
  node_t *head = parse_source("probe p:e {"
                              "  if (a) { out(\"a\"); }"
                              "  else if (b) { out(\"b\"); }"
                              "  else { out(\"c\"); }"
                              "}");
  node_t *node = head->probe.stmts;

  ASSERT_EQ(NODE_IF, node->type);
  ASSERT_STR_EQ("out", node->iff.then->name);

  ASSERT_EQ(NODE_IF, node->iff.els->type);
  ASSERT_STR_EQ("b", node->iff.els->iff.cond->name);
  ASSERT_STR_EQ("b", node->iff.els->iff.then->call.args->name);

  ASSERT_STR_EQ("out", node->iff.els->iff.els->name);
  ASSERT_STR_EQ("c", node->iff.els->iff.els->call.args->name);
  free_node_list(head);
}

void test_unroll_statement(test_suite_t *suite) {
  node_t *head = parse_source("probe p:e { unroll 8 { out(\"x\"); } }");
  node_t *node = head->probe.stmts;

  ASSERT_EQ(NODE_UNROLL, node->type);
  ASSERT_EQ(8, node->unroll.count);
  ASSERT_STR_EQ("out", node->unroll.stmts->name);
  free_node_list(head);
}

void test_for_range_statement(test_suite_t *suite) {
  node_t *head =
      parse_source("probe p:e { for (i : 0..3) { out(\"%d\", i); } }");
  node_t *node = head->probe.stmts;

  ASSERT_EQ(NODE_FOR, node->type);
  ASSERT_EQ(NODE_VAR, node->for_loop.var->type);
  ASSERT_STR_EQ("i", node->for_loop.var->name);
  ASSERT_EQ(NODE_INT, node->for_loop.start->type);
  ASSERT_EQ(0, node->for_loop.start->integer);
  ASSERT_EQ(NODE_INT, node->for_loop.end->type);
  ASSERT_EQ(3, node->for_loop.end->integer);
  ASSERT_NULL(node->for_loop.iterable);
  ASSERT_STR_EQ("out", node->for_loop.stmts->name);
  free_node_list(head);
}

void test_for_iterable_statement(test_suite_t *suite) {
  node_t *head = parse_source("map m: int[int];"
                              "probe p:e { for (kv : m) { } }");
  node_t *node = head->next->probe.stmts;

  ASSERT_EQ(NODE_FOR, node->type);
  ASSERT_STR_EQ("kv", node->for_loop.var->name);
  ASSERT_NULL(node->for_loop.start);
  ASSERT_NULL(node->for_loop.end);
  ASSERT_STR_EQ("m", node->for_loop.iterable->name);
  free_node_list(head);
}

void test_for_range_with_expressions(test_suite_t *suite) {
  node_t *head = parse_source("probe p:e { n := 3; for (i : n..n+1) { } }");
  node_t *node = head->probe.stmts->next;

  ASSERT_EQ(NODE_FOR, node->type);
  ASSERT_EQ(NODE_VAR, node->for_loop.start->type);
  ASSERT_STR_EQ("n", node->for_loop.start->name);
  ASSERT_EQ(NODE_EXPR, node->for_loop.end->type);
  ASSERT_EQ(OP_ADD, node->for_loop.end->expr.opcode);
  free_node_list(head);
}

void test_for_nested(test_suite_t *suite) {
  node_t *head =
      parse_source("probe p:e { for (i : 0..2) { for (j : 0..2) { } } }");
  node_t *outer = head->probe.stmts;

  ASSERT_EQ(NODE_FOR, outer->type);
  ASSERT_EQ(NODE_FOR, outer->for_loop.stmts->type);
  ASSERT_STR_EQ("j", outer->for_loop.stmts->for_loop.var->name);
  ASSERT_NULL(outer->for_loop.stmts->next);
  free_node_list(head);
}

void test_cast_initializer(test_suite_t *suite) {
  node_t *head = parse_source("kprobe f { sk := (sk_buff*) arg0; }");
  node_t *dec = head->probe.stmts;

  ASSERT_EQ(NODE_DEC, dec->type);
  ASSERT_EQ(NODE_CAST, dec->dec.expr->type);
  ASSERT_STR_EQ("sk_buff", dec->dec.expr->cast.name);
  ASSERT_STR_EQ("arg0", dec->dec.expr->cast.value);
  free_node_list(head);
}

void test_comments_and_whitespace(test_suite_t *suite) {
  node_t *head = parse_source("// header\n"
                              "probe p:e {\n"
                              "  // body\n"
                              "  a:=1+2;\n"
                              "}\n"
                              "// trailer\n");
  node_t *expr = head->probe.stmts->dec.expr;

  ASSERT_EQ(NODE_DEC, head->probe.stmts->type);
  ASSERT_EQ(OP_ADD, expr->expr.opcode);
  free_node_list(head);
}

void test_error_missing_block(test_suite_t *suite) {
  lexer_t *lexer = lexer_init((char *)"probe syscalls:sys_enter_open");
  parser_t *parser = parser_init(lexer);
  node_t *node = parse_program(parser);

  ASSERT_NULL(node);
  ASSERT_NOT_NULL(strstr(parser_error(parser), "expected Left Brace"));
  parser_destroy(parser);
}

void test_error_missing_semicolon(test_suite_t *suite) {
  lexer_t *lexer = lexer_init((char *)"probe p:e { a := 1 }");
  parser_t *parser = parser_init(lexer);
  node_t *node = parse_program(parser);

  ASSERT_NULL(node);
  ASSERT_NOT_NULL(strstr(parser_error(parser), "expected Semicolon"));
  parser_destroy(parser);
}

void test_error_missing_parenthesis(test_suite_t *suite) {
  lexer_t *lexer = lexer_init((char *)"probe p:e { out(\"x\"; }");
  parser_t *parser = parser_init(lexer);
  node_t *node = parse_program(parser);

  ASSERT_NULL(node);
  ASSERT_NOT_NULL(strstr(parser_error(parser), "expected Right Paren"));
  parser_destroy(parser);
}

void test_error_empty_script(test_suite_t *suite) {
  lexer_t *lexer = lexer_init((char *)"");
  parser_t *parser = parser_init(lexer);
  node_t *node = parse_program(parser);

  ASSERT_NULL(node);
  ASSERT_NOT_NULL(strstr(parser_error(parser), "empty script"));
  parser_destroy(parser);
}

void test_error_unknown_item(test_suite_t *suite) {
  lexer_t *lexer = lexer_init((char *)"fnord { }");
  parser_t *parser = parser_init(lexer);
  node_t *node = parse_program(parser);

  ASSERT_NULL(node);
  ASSERT_NOT_NULL(strstr(parser_error(parser), "got Ident 'fnord'"));
  parser_destroy(parser);
}

void test_error_probe_without_event(test_suite_t *suite) {
  lexer_t *lexer = lexer_init((char *)"probe syscalls: { }");
  parser_t *parser = parser_init(lexer);
  node_t *node = parse_program(parser);

  ASSERT_NULL(node);
  ASSERT_NOT_NULL(strstr(parser_error(parser), "expected Ident"));
  parser_destroy(parser);
}

void test_error_if_without_block(test_suite_t *suite) {
  lexer_t *lexer = lexer_init((char *)"probe p:e { if (a == 1) out(\"x\"); }");
  parser_t *parser = parser_init(lexer);
  node_t *node = parse_program(parser);

  ASSERT_NULL(node);
  ASSERT_NOT_NULL(strstr(parser_error(parser), "expected Left Brace"));
  parser_destroy(parser);
}

void test_error_declaration_without_lvalue(test_suite_t *suite) {
  lexer_t *lexer = lexer_init((char *)"probe p:e { 1 := 2; }");
  parser_t *parser = parser_init(lexer);
  node_t *node = parse_program(parser);

  ASSERT_NULL(node);
  ASSERT_NOT_NULL(strstr(parser_error(parser), "left of ':='"));
  parser_destroy(parser);
}

void test_error_call_of_non_name(test_suite_t *suite) {
  lexer_t *lexer = lexer_init((char *)"probe p:e { 1(); }");
  parser_t *parser = parser_init(lexer);
  node_t *node = parse_program(parser);

  ASSERT_NULL(node);
  ASSERT_NOT_NULL(strstr(parser_error(parser), "function name"));
  parser_destroy(parser);
}

void test_error_unterminated_block(test_suite_t *suite) {
  lexer_t *lexer = lexer_init((char *)"probe p:e { out(\"x\");");
  parser_t *parser = parser_init(lexer);
  node_t *node = parse_program(parser);

  ASSERT_NULL(node);
  ASSERT_NOT_NULL(strstr(parser_error(parser), "expected Right Brace"));
  parser_destroy(parser);
}

void test_error_method_on_scalar(test_suite_t *suite) {
  lexer_t *lexer = lexer_init((char *)"probe p:e { a.count(); }");
  parser_t *parser = parser_init(lexer);
  node_t *node = parse_program(parser);

  ASSERT_NULL(node);
  ASSERT_NOT_NULL(strstr(parser_error(parser), "needs a map"));
  parser_destroy(parser);
}

void test_error_method_without_parens(test_suite_t *suite) {
  lexer_t *lexer = lexer_init((char *)"probe p:e { map[pid()].count; }");
  parser_t *parser = parser_init(lexer);
  node_t *node = parse_program(parser);

  ASSERT_NULL(node);
  ASSERT_NOT_NULL(strstr(parser_error(parser), "expected Left Paren"));
  parser_destroy(parser);
}

void test_error_method_without_name(test_suite_t *suite) {
  lexer_t *lexer = lexer_init((char *)"probe p:e { map[pid()].(); }");
  parser_t *parser = parser_init(lexer);
  node_t *node = parse_program(parser);

  ASSERT_NULL(node);
  ASSERT_NOT_NULL(strstr(parser_error(parser), "expected Ident"));
  parser_destroy(parser);
}

void test_error_pipeline_operator_is_gone(test_suite_t *suite) {
  lexer_t *lexer = lexer_init((char *)"probe p:e { map[pid()] |> count(); }");
  parser_t *parser = parser_init(lexer);
  node_t *node = parse_program(parser);

  ASSERT_NULL(node);
  ASSERT_NOT_NULL(strstr(parser_error(parser), "expected Semicolon"));
  parser_destroy(parser);
}

void test_error_index_of_call(test_suite_t *suite) {
  lexer_t *lexer = lexer_init((char *)"probe p:e { f()[0]; }");
  parser_t *parser = parser_init(lexer);
  node_t *node = parse_program(parser);

  ASSERT_NULL(node);
  ASSERT_NOT_NULL(strstr(parser_error(parser), "map name"));
  parser_destroy(parser);
}

TEST_SUITE(parser_tests) {
  TEST_CASE(map_declaration);
  TEST_CASE(map_is_not_a_keyword);
  TEST_CASE(map_declaration_errors);
  TEST_CASE(syscall_probe);
  TEST_CASE(tracepoint_category);
  TEST_CASE(probe_category_is_verbatim);
  TEST_CASE(kprobe);
  TEST_CASE(mixed_probes_and_begin);
  TEST_CASE(empty_probe);
  TEST_CASE(integer_literal);
  TEST_CASE(string_literal);
  TEST_CASE(declaration);
  TEST_CASE(assignment);
  TEST_CASE(arithmetic_precedence);
  TEST_CASE(comparison_precedence);
  TEST_CASE(access_operator);
  TEST_CASE(map_method);
  TEST_CASE(map_method_without_spaces);
  TEST_CASE(map_method_keeps_other_statements);
  TEST_CASE(map_store);
  TEST_CASE(map_declare_operator_rejected);
  TEST_CASE(map_lookup_argument);
  TEST_CASE(call_arguments);
  TEST_CASE(nested_call_arguments);
  TEST_CASE(if_statement);
  TEST_CASE(if_else_statement);
  TEST_CASE(else_if_chain);
  TEST_CASE(unroll_statement);
  TEST_CASE(for_range_statement);
  TEST_CASE(for_iterable_statement);
  TEST_CASE(for_range_with_expressions);
  TEST_CASE(for_nested);
  TEST_CASE(cast_initializer);
  TEST_CASE(comments_and_whitespace);
  TEST_CASE(error_missing_block);
  TEST_CASE(error_missing_semicolon);
  TEST_CASE(error_missing_parenthesis);
  TEST_CASE(error_empty_script);
  TEST_CASE(error_unknown_item);
  TEST_CASE(error_probe_without_event);
  TEST_CASE(error_if_without_block);
  TEST_CASE(error_declaration_without_lvalue);
  TEST_CASE(error_call_of_non_name);
  TEST_CASE(error_unterminated_block);
  TEST_CASE(error_method_on_scalar);
  TEST_CASE(error_method_without_parens);
  TEST_CASE(error_method_without_name);
  TEST_CASE(error_pipeline_operator_is_gone);
  TEST_CASE(error_index_of_call);
}

int main(void) {
  test_suite_t *suite = test_suite_create("Parser Tests");
  g_current_suite = suite;

  test_suite_parser_tests(suite);
  test_suite_print_results(suite);

  int exit_code = (suite->failed == 0) ? 0 : 1;
  test_suite_destroy(suite);
  return exit_code;
}
