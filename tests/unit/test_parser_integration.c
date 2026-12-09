#include <dirent.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ast.h"
#include "lexer.h"
#include "memory.h"
#include "parser.h"
#include "test_framework.h"
#include "text.h"

/*
 * Integration tests for the parser.
 *
 * Every test parses a whole script and compares the resulting tree with an
 * expected S-expression, so it exercises the lexer, the parser and the tree
 * constructors together. The examples/ directory is parsed as well, which keeps
 * the parser and the shipped scripts in sync.
 */

#define MAX_EXAMPLE_FILES 64
#define MAX_EXAMPLE_PATH 512

typedef struct {
  char *data;
  size_t size;
  size_t capacity;
} text_buffer_t;

static int compare_names(const void *left, const void *right) {
  return strcmp(*(char *const *)left, *(char *const *)right);
}

static void buffer_reserve(text_buffer_t *buffer, size_t extra) {
  size_t required = buffer->size + extra + 1;
  size_t capacity;

  if (required <= buffer->capacity)
    return;

  capacity = buffer->capacity ? buffer->capacity : 256;
  while (capacity < required)
    capacity *= 2;

  buffer->data = xrealloc(buffer->data, capacity);
  buffer->capacity = capacity;
}

static void buffer_append(text_buffer_t *buffer, const char *format, ...)
    __attribute__((format(printf, 2, 3)));

static void buffer_append(text_buffer_t *buffer, const char *format, ...) {
  va_list arguments, copy;
  int length;

  va_start(arguments, format);
  va_copy(copy, arguments);
  length = vsnprintf(NULL, 0, format, copy);
  va_end(copy);

  if (length < 0) {
    va_end(arguments);
    return;
  }

  buffer_reserve(buffer, (size_t)length);
  vsnprintf(buffer->data + buffer->size, buffer->capacity - buffer->size,
            format, arguments);
  va_end(arguments);

  buffer->size += (size_t)length;
}

static const char *op_name(int opcode) {
  switch (opcode) {
  case OP_ADD:
    return "add";
  case OP_SUB:
    return "sub";
  case OP_MUL:
    return "mul";
  case OP_DIV:
    return "div";
  case OP_OR:
    return "or";
  case OP_AND:
    return "and";
  case OP_LSH:
    return "lsh";
  case OP_RSH:
    return "rsh";
  case OP_NEG:
    return "neg";
  case OP_MOD:
    return "mod";
  case OP_XOR:
    return "xor";
  case OP_MOV:
    return "mov";
  case OP_EQ:
    return "eq";
  case OP_GT:
    return "gt";
  case OP_GE:
    return "ge";
  case OP_LT:
    return "lt";
  case OP_LE:
    return "le";
  case OP_NE:
    return "ne";
  case OP_JA:
    return "ja";
  case OP_METHOD:
    return "method";
  case OP_ACCESS:
    return "access";
  default:
    return "illegal";
  }
}

static const char *string_name(const char *string) {
  return string ? string : "";
}

static void dump_string(text_buffer_t *buffer, const char *string) {
  const char *cursor;

  buffer_append(buffer, "\"");

  for (cursor = string_name(string); *cursor; cursor++) {
    switch (*cursor) {
    case '\n':
      buffer_append(buffer, "\\n");
      break;
    case '\r':
      buffer_append(buffer, "\\r");
      break;
    case '\t':
      buffer_append(buffer, "\\t");
      break;
    case '"':
      buffer_append(buffer, "\\\"");
      break;
    default:
      buffer_append(buffer, "%c", *cursor);
      break;
    }
  }

  buffer_append(buffer, "\"");
}

static void dump_node(text_buffer_t *buffer, const node_t *node);

static void dump_list(text_buffer_t *buffer, const node_t *list) {
  const node_t *node;

  for (node = list; node; node = node->next) {
    buffer_append(buffer, " ");
    dump_node(buffer, node);
  }
}

static void dump_node(text_buffer_t *buffer, const node_t *node) {
  switch (node->type) {
  case NODE_PROBE:
  case NODE_KPROBE:
    buffer_append(buffer, "(%s ",
                  node->type == NODE_PROBE ? "probe" : "kprobe");
    dump_string(buffer, node->probe.name);
    dump_list(buffer, node->probe.stmts);
    buffer_append(buffer, ")");
    break;
  case NODE_TEST:
    buffer_append(buffer, "(test ");
    dump_string(buffer, node->probe.name);
    dump_list(buffer, node->probe.stmts);
    buffer_append(buffer, ")");
    break;
  case NODE_DEC:
    buffer_append(buffer, "(decl ");
    dump_node(buffer, node->dec.var);
    buffer_append(buffer, " ");
    dump_node(buffer, node->dec.expr);
    buffer_append(buffer, ")");
    break;
  case NODE_ASSIGN:
    buffer_append(buffer, "(assign ");
    dump_node(buffer, node->assign.lval);
    buffer_append(buffer, " ");
    dump_node(buffer, node->assign.expr);
    buffer_append(buffer, ")");
    break;
  case NODE_VAR:
    buffer_append(buffer, "$");
    buffer_append(buffer, "%s", string_name(node->name));
    break;
  case NODE_MAP:
    buffer_append(buffer, "(map $%s", string_name(node->name));
    dump_list(buffer, node->map.args);
    buffer_append(buffer, ")");
    break;
  case NODE_MAP_DECL:
    buffer_append(buffer, "(map-decl $%s %s %s %s)", string_name(node->name),
                  string_name(node->map_decl.kind),
                  string_name(node->map_decl.key_type),
                  string_name(node->map_decl.value_type));
    break;
  case NODE_CALL:
    buffer_append(buffer, "(call %s", string_name(node->name));
    dump_list(buffer, node->call.args);
    buffer_append(buffer, ")");
    break;
  case NODE_STR:
    dump_string(buffer, node->name);
    break;
  case NODE_INT:
    buffer_append(buffer, "%" PRId64, node->integer);
    break;
  case NODE_EXPR:
    buffer_append(buffer, "(%s", op_name(node->expr.opcode));
    if (node->expr.left) {
      buffer_append(buffer, " ");
      dump_node(buffer, node->expr.left);
    }
    buffer_append(buffer, " ");
    dump_node(buffer, node->expr.right);
    buffer_append(buffer, ")");
    break;
  case NODE_IF:
    buffer_append(buffer, "(if ");
    dump_node(buffer, node->iff.cond);
    buffer_append(buffer, " (then");
    dump_list(buffer, node->iff.then);
    buffer_append(buffer, ")");
    if (node->iff.els) {
      buffer_append(buffer, " (else");
      dump_list(buffer, node->iff.els);
      buffer_append(buffer, ")");
    }
    buffer_append(buffer, ")");
    break;
  case NODE_UNROLL:
    buffer_append(buffer, "(unroll %zu", node->unroll.count);
    dump_list(buffer, node->unroll.stmts);
    buffer_append(buffer, ")");
    break;
  case NODE_FOR:
    buffer_append(buffer, "(for ");
    dump_node(buffer, node->for_loop.var);
    buffer_append(buffer, " ");
    if (node->for_loop.iterable) {
      dump_node(buffer, node->for_loop.iterable);
    } else {
      dump_node(buffer, node->for_loop.start);
      buffer_append(buffer, "..");
      dump_node(buffer, node->for_loop.end);
    }
    dump_list(buffer, node->for_loop.stmts);
    buffer_append(buffer, ")");
    break;
  case NODE_CAST:
    buffer_append(buffer, "(cast %s %s)", string_name(node->cast.name),
                  string_name(node->cast.value));
    break;
  case NODE_REC:
    buffer_append(buffer, "(rec");
    dump_list(buffer, node->rec.args);
    buffer_append(buffer, ")");
    break;
  default:
    buffer_append(buffer, "(node-%d)", (int)node->type);
    break;
  }
}

/* Returns the tree of `node` as one S-expression; caller frees the result. */
static char *dump_program(const node_t *node) {
  text_buffer_t buffer = {0};

  buffer_append(&buffer, "");

  if (!node) {
    buffer_append(&buffer, "<empty>");
  } else {
    const node_t *item;

    for (item = node; item; item = item->next) {
      if (item != node)
        buffer_append(&buffer, " ");
      dump_node(&buffer, item);
    }
  }

  return buffer.data;
}

/* Parses `source`; the caller must free the tree and destroy the parser. */
static node_t *parse_source(const char *source, parser_t **parser_out) {
  lexer_t *lexer = lexer_init((char *)source);
  parser_t *parser = parser_init(lexer);
  node_t *node = parse_program(parser);

  *parser_out = parser;
  return node;
}

typedef struct {
  const char *name;
  const char *source;
  const char *expected;
} script_case_t;

/* Every script case is reported as its own test result. */
static void run_script_case(const script_case_t *test_case) {
  test_result_t *result = test_suite_begin_result(
      g_current_suite, test_case->name, __FILE__, __LINE__);
  parser_t *parser;
  node_t *node = parse_source(test_case->source, &parser);
  char *actual;

  if (!node) {
    test_result_fail(result, __FILE__, __LINE__, "unexpected parse error: %s",
                     parser_error(parser));
    parser_destroy(parser);
    return;
  }

  actual = dump_program(node);

  if (strcmp(actual, test_case->expected) != 0) {
    test_result_fail(result, __FILE__, __LINE__,
                     "tree mismatch\n       expected: %s\n       actual:   %s",
                     test_case->expected, actual);
  }

  free(actual);
  free_node_list(node);
  parser_destroy(parser);
}

typedef struct {
  const char *name;
  const char *source;
  const char *message;
} error_case_t;

static void run_error_case(const error_case_t *test_case) {
  test_result_t *result = test_suite_begin_result(
      g_current_suite, test_case->name, __FILE__, __LINE__);
  parser_t *parser;
  node_t *node = parse_source(test_case->source, &parser);

  if (node) {
    test_result_fail(result, __FILE__, __LINE__,
                     "expected a parse error, got a tree");
    free_node_list(node);
  } else if (!strstr(parser_error(parser), test_case->message)) {
    test_result_fail(result, __FILE__, __LINE__,
                     "expected the error to mention \"%s\", got \"%s\"",
                     test_case->message, parser_error(parser));
  }

  parser_destroy(parser);
}

static const script_case_t script_cases[] = {
    {"map_declaration", "map enter: str[int];\nprobe p:e { }",
     "(map-decl $enter hash int str) (probe \"p/e\")"},

    {"map_declaration_shared",
     "map enter: str[int];\n"
     "probe a:b { enter[pid()] = args->filename; }\n"
     "probe c:d { out(\"%s\", enter[pid()]); }",
     "(map-decl $enter hash int str) "
     "(probe \"a/b\" (assign (map $enter (call pid)) (access $args "
     "$filename))) "
     "(probe \"c/d\" (call out \"%s\" (map $enter (call pid))))"},

    {"probe_only", "probe net:net_dev_start_xmit { }",
     "(probe \"net/net_dev_start_xmit\")"},

    {"probe_empty_body", "probe sched:sched_wakeup{}",
     "(probe \"sched/sched_wakeup\")"},

    {"probe_category_is_verbatim", "probe syscall:sys_enter_open { }",
     "(probe \"syscall/sys_enter_open\")"},

    {"probe_category_keeps_case", "probe Syscalls:x { }",
     "(probe \"Syscalls/x\")"},

    {"probe_category_with_underscore", "probe power:cpu_frequency { }",
     "(probe \"power/cpu_frequency\")"},

    {"kprobe_only", "kprobe dev_queue_xmit { }", "(kprobe \"dev_queue_xmit\")"},

    {"begin_block", "BEGIN { out(\"pid: %d\\n\", pid()); }",
     "(test \"BEGIN\" (call out \"pid: %d\\n\" (call pid)))"},

    {"end_block", "END { out(\"bye\"); }", "(test \"END\" (call out \"bye\"))"},

    {"begin_probe_end", "BEGIN { }probe s:sched_wakeup { }kprobe f { }END { }",
     "(test \"BEGIN\") (probe \"s/sched_wakeup\") (kprobe \"f\") (test "
     "\"END\")"},

    {"statement_per_line", "probe p:e {\n  out(\"a\");\n  out(\"b\");\n}",
     "(probe \"p/e\" (call out \"a\") (call out \"b\"))"},

    {"comment_only_block", "probe p:e {\n  // nothing to see here\n}",
     "(probe \"p/e\")"},

    {"declaration", "probe p:e { len := 42; }",
     "(probe \"p/e\" (decl $len 42))"},

    {"declaration_from_call", "probe p:e { len := args->len; }",
     "(probe \"p/e\" (decl $len (access $args $len)))"},

    {"declaration_of_arithmetic", "probe p:e { a := 1 + 2; }",
     "(probe \"p/e\" (decl $a (add 1 2)))"},

    {"declaration_without_spaces", "probe p:e{a:=1+2;}",
     "(probe \"p/e\" (decl $a (add 1 2)))"},

    {"product_binds_tighter_than_sum", "probe p:e { a := 1 + 2 * 3; }",
     "(probe \"p/e\" (decl $a (add 1 (mul 2 3))))"},

    {"sum_binds_tighter_than_comparison", "probe p:e { a := 1 + 2 >= 3; }",
     "(probe \"p/e\" (decl $a (ge (add 1 2) 3)))"},

    {"sum_is_left_associative", "probe p:e { a := 1 - 2 + 3; }",
     "(probe \"p/e\" (decl $a (add (sub 1 2) 3)))"},

    {"product_is_left_associative", "probe p:e { a := 8 / 4 * 2; }",
     "(probe \"p/e\" (decl $a (mul (div 8 4) 2)))"},

    {"comparison_operators", "probe p:e { a := 1 < 2; b := 2 <= 3; }",
     "(probe \"p/e\" (decl $a (lt 1 2)) (decl $b (le 2 3)))"},

    {"comparison_operators_reversed",
     "probe p:e { c := 3 > 4; d := 4 >= 5; e := 5 == 6; }",
     "(probe \"p/e\" (decl $c (gt 3 4)) (decl $d (ge 4 5)) (decl $e (eq 5 "
     "6)))"},

    {"access_chain", "probe p:e { a := args->ret + 1; }",
     "(probe \"p/e\" (decl $a (add (access $args $ret) 1)))"},

    {"access_binds_tighter_than_product", "probe p:e { a := args->len * 2; }",
     "(probe \"p/e\" (decl $a (mul (access $args $len) 2)))"},

    {"call_without_arguments", "probe p:e { out(); }",
     "(probe \"p/e\" (call out))"},

    {"call_with_many_arguments", "probe p:e { out(\"%d %s\", pid(), comm()); }",
     "(probe \"p/e\" (call out \"%d %s\" (call pid) (call comm)))"},

    {"nested_calls", "probe p:e { out(\"%d\", pid() + tid()); }",
     "(probe \"p/e\" (call out \"%d\" (add (call pid) (call tid))))"},

    {"map_store", "probe p:e { enter[pid()] = args->filename; }",
     "(probe \"p/e\" (assign (map $enter (call pid)) (access $args "
     "$filename)))"},

    {"map_store_literal_key", "probe p:e { m[1] = 2; }",
     "(probe \"p/e\" (assign (map $m 1) 2))"},

    {"map_lookup_argument", "probe p:e { out(\"%s\", enter[pid()]); }",
     "(probe \"p/e\" (call out \"%s\" (map $enter (call pid))))"},

    {"map_method_count", "probe p:e { map[comm()].count(); }",
     "(probe \"p/e\" (method (map $map (call comm)) (call count)))"},

    {"map_method_without_spaces", "probe p:e{map[comm()].count();}",
     "(probe \"p/e\" (method (map $map (call comm)) (call count)))"},

    {"map_method_hist", "probe p:e { lat[comm(), pid()].hist(); }",
     "(probe \"p/e\" (method (map $lat (call comm) (call pid)) (call hist)))"},

    {"map_method_with_literal_key", "probe p:e { seen[1].count(); }",
     "(probe \"p/e\" (method (map $seen 1) (call count)))"},

    {"map_method_after_declarations",
     "probe p:e { a := 1; map[comm()].count(); }",
     "(probe \"p/e\" (decl $a 1) (method (map $map (call comm)) (call "
     "count)))"},

    {"if_statement", "probe p:e { if (len > 0) { out(\"x\"); } }",
     "(probe \"p/e\" (if (gt $len 0) (then (call out \"x\"))))"},

    {"if_else_statement",
     "probe p:e { if (a == 1) { out(\"a\"); } else { out(\"b\"); } }",
     "(probe \"p/e\" (if (eq $a 1) (then (call out \"a\")) (else (call out "
     "\"b\"))))"},

    {"if_else_if_statement",
     "probe p:e {\n  if (a == 1) { out(\"a\"); }\n  else if (b == 2) { "
     "out(\"b\"); }\n  else { out(\"c\"); }\n}",
     "(probe \"p/e\" (if (eq $a 1) (then (call out \"a\")) (else (if (eq $b 2) "
     "(then (call out \"b\")) (else (call out \"c\"))))))"},

    {"if_in_if", "probe p:e {\n  if (a) { if (b) { out(\"x\"); } }\n}",
     "(probe \"p/e\" (if $a (then (if $b (then (call out \"x\"))))))"},

    {"unroll_statement", "probe p:e { unroll 4 { out(\"x\"); } }",
     "(probe \"p/e\" (unroll 4 (call out \"x\")))"},

    {"unroll_empty_body", "probe p:e { unroll 2 { } }",
     "(probe \"p/e\" (unroll 2))"},

    {"for_range", "probe p:e { for (i : 0..3) { out(\"%d\", i); } }",
     "(probe \"p/e\" (for $i 0..3 (call out \"%d\" $i)))"},
    {"for_range_negative", "probe p:e { for (i : -2..2) { } }",
     "(probe \"p/e\" (for $i (neg 2)..2))"},

    {"for_range_empty_body", "probe p:e { for (i : 0..2) { } }",
     "(probe \"p/e\" (for $i 0..2))"},

    {"for_range_variable_bounds", "probe p:e { n := 4; for (i : 1..n) { } }",
     "(probe \"p/e\" (decl $n 4) (for $i 1..$n))"},

    {"for_nested",
     "probe p:e { for (i : 0..2) { for (j : 0..2) { out(\"%d\", j); } } }",
     "(probe \"p/e\" (for $i 0..2 (for $j 0..2 (call out \"%d\" $j))))"},

    {"for_over_map", "map m: int[int];\nprobe p:e { for (kv : m) { } }",
     "(map-decl $m hash int int) (probe \"p/e\" (for $kv $m))"},

    {"for_then_statement",
     "probe p:e { for (sum : 0..3) { out(\"%d\", sum); } out(\"done\"); }",
     "(probe \"p/e\" (for $sum 0..3 (call out \"%d\" $sum)) (call out "
     "\"done\"))"},

    {"cast_initializer", "kprobe f { sk := (sk_buff*) arg0; }",
     "(kprobe \"f\" (decl $sk (cast sk_buff arg0)))"},

    {"cast_then_access",
     "kprobe f { sk := (sk_buff*) arg1; out(\"%d\", sk->len); }",
     "(kprobe \"f\" (decl $sk (cast sk_buff arg1)) (call out \"%d\" (access "
     "$sk $len)))"},

    {"assignment_statement", "probe p:e { a = 1; }",
     "(probe \"p/e\" (assign $a 1))"},

    {"string_with_escapes", "probe p:e { out(\"a\\tb\\n\"); }",
     "(probe \"p/e\" (call out \"a\\tb\\n\"))"},

    {"empty_string_argument", "probe p:e { out(\"\"); }",
     "(probe \"p/e\" (call out \"\"))"},

    {"multi_probe_map_sharing",
     "probe syscalls:sys_enter_open {\n  enter[pid()] = "
     "args->filename;\n}\nprobe syscalls:sys_exit_open {\n  ret := args->ret;\n"
     "  out(\"%d %s\", ret, enter[pid()]);\n}",
     "(probe \"syscalls/sys_enter_open\" (assign (map $enter (call pid)) "
     "(access $args $filename))) (probe \"syscalls/sys_exit_open\" (decl $ret "
     "(access "
     "$args $ret)) (call out \"%d %s\" $ret (map $enter (call pid))))"},
};

static const error_case_t error_cases[] = {
    {"error_empty_script", "", "empty script"},
    {"error_only_comment", "// nothing\n", "empty script"},
    {"error_unknown_item", "fnord x { }", "probe, kprobe, BEGIN, or END"},
    {"error_probe_without_category", "probe { }", "expected Ident"},
    {"error_probe_without_colon", "probe sched { }", "expected Colon"},
    {"error_probe_without_event", "probe sched: { }", "expected Ident"},
    {"error_probe_without_block", "probe sched:sched_wakeup",
     "expected Left "
     "Brace"},
    {"error_kprobe_without_name", "kprobe { }", "expected Ident"},
    {"error_begin_without_block", "BEGIN", "expected Left Brace"},
    {"error_statement_without_semicolon", "probe p:e { a := 1 }",
     "expected Semicolon"},
    {"error_expression_statement", "probe p:e { out(\"x\") }",
     "expected Semicolon"},
    {"error_empty_statement", "probe p:e { ; }", "an expression"},
    {"error_call_without_closing_paren", "probe p:e { out(\"x\"; }",
     "expected Right Paren"},
    {"error_trailing_comma", "probe p:e { out(\"x\", ); }", "an expression"},
    {"error_map_without_key", "probe p:e { out(\"%s\", enter[]); }",
     "at least one key"},
    {"error_map_without_closing_bracket", "probe p:e { out(\"%s\", enter[1); }",
     "expected Right Bracket"},
    {"error_index_call_result", "probe p:e { f()[0]; }", "map name"},
    {"error_call_non_name", "probe p:e { 1(); }", "function name"},
    {"error_declaration_of_number", "probe p:e { 1 := 2; }", "left of ':='"},
    {"error_assignment_of_call", "probe p:e { pid() = 1; }", "left of '='"},
    {"error_if_without_condition", "probe p:e { if () { } }", "an expression"},
    {"error_if_without_closing_paren", "probe p:e { if (a { } }",
     "expected Right Paren"},
    {"error_if_without_block", "probe p:e { if (a) out(\"x\"); }",
     "expected Left Brace"},
    {"error_else_without_block", "probe p:e { if (a) { } else out(\"x\"); }",
     "expected Left Brace"},
    {"error_unroll_without_count", "probe p:e { unroll { } }", "expected Int"},
    {"error_unroll_without_block", "probe p:e { unroll 2 out(\"x\"); }",
     "expected Left Brace"},
    {"error_for_without_variable", "probe p:e { for (: 0..2) { } }",
     "expected Ident"},
    {"error_for_without_colon", "probe p:e { for (i 0..2) { } }",
     "expected Colon"},
    {"error_for_without_block", "probe p:e { for (i : 0..2) out(\"x\"); }",
     "expected Left Brace"},
    {"error_cast_without_star", "kprobe f { sk := (sk_buff) arg0; }",
     "expected Star"},
    {"error_cast_without_argument", "kprobe f { sk := (sk_buff*) ; }",
     "expected Ident"},
    {"error_unterminated_block", "probe p:e { out(\"x\");",
     "expected Right "
     "Brace"},
    {"error_incomplete_expression", "probe p:e { a := 1 + ; }",
     "an expression"},
    {"error_incomplete_call", "probe p:e { out(\"%d\", ); }", "an expression"},
    {"error_illegal_token_in_statement", "probe p:e { out(\"x\") @; }",
     "expected Semicolon"},
    {"error_illegal_token_in_expression", "probe p:e { a := @; }",
     "an expression"},
    {"error_method_on_scalar", "probe p:e { a.count(); }", "needs a map"},
    {"error_method_without_parens", "probe p:e { map[pid()].count; }",
     "expected Left Paren"},
    {"error_method_without_name", "probe p:e { map[pid()].(); }",
     "expected Ident"},
    {"error_pipeline_operator_is_gone", "probe p:e { map[pid()] |> count(); }",
     "expected Semicolon"},
    {"error_dot_on_call", "probe p:e { pid().count(); }", "needs a map"},
};

static void run_example_file(const char *path) {
  test_result_t *result =
      test_suite_begin_result(g_current_suite, path, __FILE__, __LINE__);
  char *source = file_read_all(path);
  parser_t *parser;
  node_t *node;
  char *first;
  node_t *second_node;
  parser_t *second_parser;
  char *second;

  if (!source) {
    test_result_fail(result, __FILE__, __LINE__, "cannot read '%s'", path);
    return;
  }

  node = parse_source(source, &parser);
  if (!node) {
    test_result_fail(result, __FILE__, __LINE__, "parse error: %s",
                     parser_error(parser));
    parser_destroy(parser);
    free(source);
    return;
  }

  first = dump_program(node);

  /* Parsing the same script twice must produce the same tree. */
  second_node = parse_source(source, &second_parser);
  if (!second_node) {
    test_result_fail(result, __FILE__, __LINE__, "second parse failed: %s",
                     parser_error(second_parser));
  } else {
    second = dump_program(second_node);
    if (strcmp(first, second) != 0) {
      test_result_fail(result, __FILE__, __LINE__,
                       "second parse differs:\n       first:  %s\n"
                       "       second: %s",
                       first, second);
    }
    free(second);
    free_node_list(second_node);
  }

  free(first);
  free_node_list(node);
  parser_destroy(second_parser);
  parser_destroy(parser);
  free(source);
}

/* Parses every shipped example; the scripts double as parser fixtures. */
static void run_example_directory(const char *directory) {
  DIR *dir = opendir(directory);
  struct dirent *entry;
  char *names[MAX_EXAMPLE_FILES] = {0};
  size_t count = 0;
  size_t i;

  if (!dir) {
    test_result_t *result =
        test_suite_begin_result(g_current_suite, directory, __FILE__, __LINE__);
    test_result_fail(result, __FILE__, __LINE__,
                     "cannot open '%s'; run the tests from the project root",
                     directory);
    return;
  }

  while ((entry = readdir(dir)) != NULL && count < MAX_EXAMPLE_FILES) {
    if (strstr(entry->d_name, ".bs") == NULL)
      continue;

    names[count] = string_duplicate(entry->d_name);
    count++;
  }

  closedir(dir);

  qsort(names, count, sizeof(names[0]), compare_names);

  for (i = 0; i < count; i++) {
    char path[MAX_EXAMPLE_PATH];

    snprintf(path, sizeof(path), "%s/%s", directory, names[i]);
    run_example_file(path);
    free(names[i]);
  }
}

/* Builds one large script and checks every item survived the parser. */
static void run_generated_script(void) {
  test_result_t *result = test_suite_begin_result(
      g_current_suite, "generated_many_probes", __FILE__, __LINE__);
  text_buffer_t buffer = {0};
  parser_t *parser;
  node_t *node, *item;
  size_t expected = 0;
  size_t actual = 0;
  char *dump;
  int i;

  for (i = 0; i < 32; i++) {
    buffer_append(&buffer,
                  "probe sched:sched_wakeup {"
                  " a := 1 + 2 * %d;"
                  " if (a > 0) { out(\"%%d\\n\", a); }"
                  " map[comm()].count();"
                  "}\n",
                  i);
    expected++;
  }

  for (i = 0; i < 8; i++) {
    buffer_append(&buffer, "kprobe f%d { out(\"k\\n\"); }\n", i);
    expected++;
  }

  buffer_append(&buffer, "BEGIN { out(\"begin\"); }\n");
  expected++;
  buffer_append(&buffer, "END { out(\"end\"); }\n");
  expected++;

  node = parse_source(buffer.data, &parser);
  if (!node) {
    test_result_fail(result, __FILE__, __LINE__, "parse error: %s",
                     parser_error(parser));
    parser_destroy(parser);
    free(buffer.data);
    return;
  }

  for (item = node; item; item = item->next)
    actual++;

  if (actual != expected) {
    test_result_fail(result, __FILE__, __LINE__, "expected %zu items, got %zu",
                     expected, actual);
  }

  dump = dump_program(node);
  if (strstr(dump, "sched/sched_wakeup") == NULL ||
      strstr(dump, "(kprobe ") == NULL) {
    test_result_fail(result, __FILE__, __LINE__,
                     "generated tree lost a probe kind");
  }
  free(dump);

  free_node_list(node);
  parser_destroy(parser);
  free(buffer.data);
}

void test_script_shapes(test_suite_t *suite) {
  size_t i;

  for (i = 0; i < sizeof(script_cases) / sizeof(script_cases[0]); i++)
    run_script_case(&script_cases[i]);
}

void test_script_errors(test_suite_t *suite) {
  size_t i;

  for (i = 0; i < sizeof(error_cases) / sizeof(error_cases[0]); i++)
    run_error_case(&error_cases[i]);
}

void test_examples(test_suite_t *suite) {
  run_example_directory("examples/tracepoint");
  run_example_directory("examples/kprobe");
}

void test_generated_script(test_suite_t *suite) {
  run_generated_script();
}

/*
 * Every prefix of a valid script must either parse or report an error; the
 * parser may never crash, hang or read past the end of the source.
 */
void test_truncated_input(test_suite_t *suite) {
  static const char *source =
      "BEGIN { out(\"begin\"); }\n"
      "probe syscalls:sys_enter_open {\n"
      "  enter[pid()] = args->filename;\n"
      "  if (pid() > 0) { out(\"%d %s\", pid(), comm()); }\n"
      "  map[comm()].count();\n"
      "}\n"
      "kprobe dev_queue_xmit {\n"
      "  sk := (sk_buff*) arg0;\n"
      "  unroll 2 { out(\"%s\", comm()); }\n"
      "}\n"
      "END { out(\"end\"); }\n";
  size_t length = strlen(source);
  size_t i;

  for (i = 0; i <= length; i++) {
    char *prefix = xmalloc(i + 1);
    parser_t *parser;
    node_t *node;

    memcpy(prefix, source, i);
    prefix[i] = '\0';

    node = parse_source(prefix, &parser);

    /* A prefix is valid only when it stops on a statement boundary. */
    if (!node && parser_error(parser)[0] == '\0') {
      test_result_t *result = test_suite_begin_result(
          g_current_suite, "truncated_input", __FILE__, __LINE__);
      test_result_fail(result, __FILE__, __LINE__,
                       "prefix of %zu bytes failed without an error message",
                       i);
      parser_destroy(parser);
      free(prefix);
      return;
    }

    free_node_list(node);
    parser_destroy(parser);
    free(prefix);
  }
}

static void print_c_string(const char *string) {
  const char *cursor;

  printf("\"");

  for (cursor = string; *cursor; cursor++) {
    switch (*cursor) {
    case '"':
      printf("\\\"");
      break;
    case '\\':
      printf("\\\\");
      break;
    case '\n':
      printf("\\n");
      break;
    case '\r':
      printf("\\r");
      break;
    case '\t':
      printf("\\t");
      break;
    default:
      putchar(*cursor);
      break;
    }
  }

  printf("\"");
}

/*
 * Prints a ready-to-paste table entry for every script case. Running
 * `./build/tests/test_parser_integration --dump` regenerates the expectations
 * of the table above when the dialect changes on purpose.
 */
static void dump_cases(void) {
  size_t i;

  for (i = 0; i < sizeof(script_cases) / sizeof(script_cases[0]); i++) {
    parser_t *parser;
    node_t *node = parse_source(script_cases[i].source, &parser);
    char *actual = dump_program(node);

    printf("    {");
    print_c_string(script_cases[i].name);
    printf(", ");
    print_c_string(script_cases[i].source);
    printf(",\n     ");
    print_c_string(actual);
    printf("},\n\n");

    free(actual);
    free_node_list(node);
    parser_destroy(parser);
  }
}

TEST_SUITE(parser_integration_tests) {
  TEST_CASE(script_shapes);
  TEST_CASE(script_errors);
  TEST_CASE(examples);
  TEST_CASE(generated_script);
  TEST_CASE(truncated_input);
}

int main(int argc, char *argv[]) {
  test_suite_t *suite = test_suite_create("Parser Integration Tests");
  g_current_suite = suite;

  if (argc > 1 && strcmp(argv[1], "--dump") == 0) {
    dump_cases();
    test_suite_destroy(suite);
    return EXIT_SUCCESS;
  }

  test_suite_parser_integration_tests(suite);
  test_suite_print_results(suite);

  int exit_code = (suite->failed == 0) ? 0 : 1;
  test_suite_destroy(suite);
  return exit_code;
}
