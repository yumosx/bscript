#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "parser.h"
#include "sema.h"
#include "test_framework.h"

/*
 * Semantic analysis tests. Everything here is pure script analysis: no tracefs
 * or BTF access, so the suite runs on any host.
 */

typedef struct result {
  sema_ctx *ctx;
  node_t *program;
} result;

static result analyze(const char *source) {
  lexer_t *lexer = lexer_init((char *)source);
  parser_t *parser = parser_init(lexer);
  result r = {0};

  r.program = parse_program(parser);
  if (!r.program) {
    fprintf(stderr, "test setup: parse failed: %s\n", parser_error(parser));
    parser_destroy(parser);
    return r;
  }
  parser_destroy(parser);

  r.ctx = sema_ctx_create();
  sema_analyze(r.ctx, r.program);
  return r;
}

static void release(result r) {
  sema_ctx_destroy(r.ctx);
  free_node_list(r.program);
}

static const char *first_message(result r) {
  return r.ctx->diag_count ? r.ctx->diags[0].message : "";
}

/* Returns the first statement of the first probe in the program. */
static const node_t *first_stmt(result r) {
  const node_t *item = r.program;

  while (item && item->type == NODE_MAP_DECL)
    item = item->next;

  return item ? item->probe.stmts : NULL;
}

/* Borrows the type stored in the context; released with the context. */
static sema_type expr_type(result r) {
  const node_t *stmt = first_stmt(r);

  return sema_type_of(r.ctx, stmt->dec.expr);
}

/* Declarations and scopes */

void test_scalar_declaration(test_suite_t *suite) {
  result r = analyze("probe p:e { a := 1 + 2; }");

  ASSERT_EQ(0, r.ctx->error_count);
  ASSERT_EQ(SEMA_TYPE_INT, expr_type(r).kind);
  release(r);
}

void test_string_declaration(test_suite_t *suite) {
  result r = analyze("probe p:e { s := \"abc\"; }");

  ASSERT_EQ(0, r.ctx->error_count);
  ASSERT_EQ(SEMA_TYPE_STR, expr_type(r).kind);
  ASSERT_EQ(4, expr_type(r).size);
  release(r);
}

void test_undefined_variable(test_suite_t *suite) {
  result r = analyze("probe p:e { out(\"%d\", missing); }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "undefined variable 'missing'") != NULL);
  release(r);
}

void test_use_before_definition(test_suite_t *suite) {
  result r = analyze("probe p:e { a := a + 1; }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "undefined variable 'a'") != NULL);
  release(r);
}

void test_duplicate_declaration(test_suite_t *suite) {
  result r = analyze("probe p:e { a := 1; a := 2; }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "already defined") != NULL);
  release(r);
}

void test_scopes_are_per_probe(test_suite_t *suite) {
  result r = analyze("probe p:e { a := 1; } probe q:f { out(\"%d\", a); }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "undefined variable 'a'") != NULL);
  release(r);
}

void test_assignment_requires_declaration(test_suite_t *suite) {
  result r = analyze("probe p:e { a = 1; }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "use := to declare") != NULL);
  release(r);
}

void test_assignment_type_mismatch(test_suite_t *suite) {
  result r = analyze("probe p:e { a := 1; a = \"x\"; }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "cannot assign str") != NULL);
  release(r);
}

/* Builtins */

void test_builtin_int(test_suite_t *suite) {
  result r = analyze("probe p:e { a := pid(); }");

  ASSERT_EQ(0, r.ctx->error_count);
  ASSERT_EQ(SEMA_TYPE_INT, expr_type(r).kind);
  release(r);
}

void test_builtin_comm(test_suite_t *suite) {
  result r = analyze("probe p:e { a := comm(); }");

  ASSERT_EQ(0, r.ctx->error_count);
  ASSERT_EQ(SEMA_TYPE_STR, expr_type(r).kind);
  ASSERT_EQ(16, expr_type(r).size);
  release(r);
}

void test_unknown_function(test_suite_t *suite) {
  result r = analyze("probe p:e { a := nope(); }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "unknown function 'nope()'") != NULL);
  release(r);
}

void test_builtin_not_in_begin(test_suite_t *suite) {
  result r = analyze("BEGIN { a := pid(); }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "not available in BEGIN") != NULL);
  release(r);
}

void test_strcmp_types(test_suite_t *suite) {
  result r = analyze("probe p:e { a := strcmp(comm(), \"x\"); }");
  ASSERT_EQ(0, r.ctx->error_count);
  release(r);

  r = analyze("probe p:e { a := strcmp(pid(), \"x\"); }");
  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "strcmp() expects str") != NULL);
  release(r);
}

/* Operators */

void test_arithmetic_on_string(test_suite_t *suite) {
  result r = analyze("probe p:e { a := comm() + 1; }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "arithmetic needs int") != NULL);
  release(r);
}

void test_compare_mismatched(test_suite_t *suite) {
  result r = analyze("probe p:e { a := pid() == comm(); }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "cannot compare") != NULL);
  release(r);
}

void test_string_ordering_rejected(test_suite_t *suite) {
  result r = analyze("probe p:e { a := comm() < \"x\"; }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "strcmp()") != NULL);
  release(r);
}

void test_string_equality_allowed(test_suite_t *suite) {
  result r = analyze("probe p:e { a := comm() == \"x\"; }");

  ASSERT_EQ(0, r.ctx->error_count);
  ASSERT_EQ(SEMA_TYPE_INT, expr_type(r).kind);
  release(r);
}

void test_division_by_zero(test_suite_t *suite) {
  result r = analyze("probe p:e { a := 1 / 0; }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "division by zero") != NULL);
  release(r);
}

/* out() format checking */

void test_out_matching(test_suite_t *suite) {
  result r = analyze("probe p:e { out(\"%-18d %-16s\\n\", pid(), comm()); }");

  ASSERT_EQ(0, r.ctx->error_count);
  release(r);
}

void test_out_type_mismatch(test_suite_t *suite) {
  result r = analyze("probe p:e { out(\"%s\", pid()); }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "expects a str, got int") != NULL);
  release(r);
}

void test_out_too_few_args(test_suite_t *suite) {
  result r = analyze("probe p:e { out(\"%d %d\", pid()); }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "expects more arguments") != NULL);
  release(r);
}

void test_out_too_many_args(test_suite_t *suite) {
  result r = analyze("probe p:e { out(\"%d\", pid(), cpu()); }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "format uses only 1") != NULL);
  release(r);
}

void test_out_percent_literal(test_suite_t *suite) {
  result r = analyze("probe p:e { out(\"100%%\"); }");

  ASSERT_EQ(0, r.ctx->error_count);
  release(r);
}

void test_out_unsupported_conversion(test_suite_t *suite) {
  result r = analyze("probe p:e { out(\"%n\", pid()); }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "unsupported conversion") != NULL);
  release(r);
}

void test_out_requires_literal(test_suite_t *suite) {
  result r = analyze("probe p:e { f := \"x\"; out(f, pid()); }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "string literal") != NULL);
  release(r);
}

/* Maps */

void test_map_declaration_and_use(test_suite_t *suite) {
  result r = analyze("map enter: str[int];\n"
                     "probe p:e { enter[pid()] = comm(); }");

  ASSERT_EQ(0, r.ctx->error_count);
  ASSERT_EQ(1, r.ctx->map_count);
  ASSERT_EQ(SEMA_MAP_HASH, r.ctx->maps[0]->kind);
  ASSERT_EQ(SEMA_TYPE_STR, r.ctx->maps[0]->value.kind);
  release(r);
}

void test_undeclared_map(test_suite_t *suite) {
  result r = analyze("probe p:e { enter[pid()] = comm(); }");

  ASSERT_TRUE(r.ctx->error_count >= 1);
  ASSERT_TRUE(strstr(first_message(r), "not declared") != NULL);
  release(r);
}

void test_map_key_type(test_suite_t *suite) {
  result r = analyze("map m: int[int];\n"
                     "probe p:e { m[comm()] = 1; }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "key must be int, got str") != NULL);
  release(r);
}

void test_map_value_type(test_suite_t *suite) {
  result r = analyze("map m: int[int];\n"
                     "probe p:e { m[pid()] = comm(); }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "cannot store str") != NULL);
  release(r);
}

void test_map_shared_between_probes(test_suite_t *suite) {
  result r = analyze("map enter: str[int];\n"
                     "probe p:e { enter[pid()] = comm(); }\n"
                     "probe q:f { out(\"%s\", enter[pid()]); }");

  ASSERT_EQ(0, r.ctx->error_count);
  release(r);
}

void test_map_count_method(test_suite_t *suite) {
  result r = analyze("map m: int[str];\n"
                     "probe p:e { m[comm()].count(); }");

  ASSERT_EQ(0, r.ctx->error_count);
  release(r);
}

void test_map_count_needs_int_value(test_suite_t *suite) {
  result r = analyze("map m: str[str];\n"
                     "probe p:e { m[comm()].count(); }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "needs int values") != NULL);
  release(r);
}

/* An aggregation is per-CPU so two CPUs never write the same value slot. */
void test_aggregation_maps_are_percpu(test_suite_t *suite) {
  result r = analyze("map c: int[int];\n"
                     "probe p:e { c[pid()].count(); }");
  ASSERT_EQ(0, r.ctx->error_count);
  ASSERT_TRUE(r.ctx->maps[0]->percpu);
  release(r);

  r = analyze("map h: int[int];\nprobe p:e { h[pid()].hist(); }");
  ASSERT_EQ(0, r.ctx->error_count);
  ASSERT_TRUE(r.ctx->maps[0]->percpu);
  release(r);
}

/* A map the script fills itself keeps one shared slot; `=` overwrites it. */
void test_plain_maps_are_not_percpu(test_suite_t *suite) {
  result r = analyze("map m: int[int];\nprobe p:e { m[pid()] = 1; }");

  ASSERT_EQ(0, r.ctx->error_count);
  ASSERT_FALSE(r.ctx->maps[0]->percpu);
  release(r);
}

void test_map_kind_names(test_suite_t *suite) {
  result r = analyze("map m: int[int] @percpu_array;\n"
                     "probe p:e { m[pid()] = 1; }");
  ASSERT_EQ(0, r.ctx->error_count);
  ASSERT_EQ(SEMA_MAP_ARRAY, r.ctx->maps[0]->kind);
  ASSERT_TRUE(r.ctx->maps[0]->percpu);
  release(r);

  r = analyze("map m: int[int] @percpu_hash;\nprobe p:e { m[pid()] = 1; }");
  ASSERT_EQ(0, r.ctx->error_count);
  ASSERT_EQ(SEMA_MAP_HASH, r.ctx->maps[0]->kind);
  ASSERT_TRUE(r.ctx->maps[0]->percpu);
  release(r);
}

void test_map_kind_unknown_lists_the_kinds(test_suite_t *suite) {
  result r = analyze("map m: int[int] @lru;\nprobe p:e { m[1] = 1; }");

  ASSERT_TRUE(r.ctx->error_count >= 1);
  ASSERT_TRUE(strstr(first_message(r), "unknown map kind 'lru'") != NULL);
  ASSERT_TRUE(strstr(first_message(r), "percpu_hash") != NULL);
  release(r);
}

/* Reading a string back from a per-CPU map would mean picking one CPU. */
void test_percpu_map_rejects_str_value(test_suite_t *suite) {
  result r = analyze("map m: str[int] @percpu_hash;\n"
                     "probe p:e { m[1] = \"x\"; }");

  ASSERT_TRUE(r.ctx->error_count >= 1);
  ASSERT_TRUE(strstr(first_message(r), "per-CPU map needs an int value") !=
              NULL);
  release(r);
}

void test_map_hist_marks_the_map(test_suite_t *suite) {
  result r = analyze("map m: int[int];\n"
                     "probe p:e { m[pid()].hist(); }");

  ASSERT_EQ(0, r.ctx->error_count);
  ASSERT_EQ(1, r.ctx->map_count);
  ASSERT_EQ(SEMA_AGG_HIST, r.ctx->maps[0]->aggregation);
  release(r);
}

void test_map_hist_needs_int_key(test_suite_t *suite) {
  result r = analyze("map m: int[str];\n"
                     "probe p:e { m[comm()].hist(); }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "hist() needs an int key") != NULL);
  release(r);
}

void test_map_hist_cannot_be_read(test_suite_t *suite) {
  result r = analyze("map m: int[int];\n"
                     "probe p:e { m[pid()].hist(); a := m[pid()]; }");

  ASSERT_TRUE(r.ctx->error_count >= 1);
  ASSERT_TRUE(strstr(first_message(r), "is a histogram") != NULL);
  release(r);
}

void test_map_hist_cannot_be_assigned(test_suite_t *suite) {
  result r = analyze("map m: int[int];\n"
                     "probe p:e { m[pid()].hist(); m[pid()] = 1; }");

  ASSERT_TRUE(r.ctx->error_count >= 1);
  ASSERT_TRUE(strstr(first_message(r), "cannot be assigned") != NULL);
  release(r);
}

void test_map_aggregations_do_not_mix(test_suite_t *suite) {
  result r = analyze("map m: int[int];\n"
                     "probe p:e { m[pid()].hist(); m[pid()].count(); }");

  ASSERT_TRUE(r.ctx->error_count >= 1);
  ASSERT_TRUE(strstr(first_message(r), "cannot mix aggregations") != NULL);
  release(r);
}

void test_map_unknown_method(test_suite_t *suite) {
  result r = analyze("map m: int[str];\n"
                     "probe p:e { m[comm()].nope(); }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "unknown map method") != NULL);
  release(r);
}

void test_map_duplicate_declaration(test_suite_t *suite) {
  result r = analyze("map m: int[int];\n"
                     "map m: int[int];\n"
                     "probe p:e { m[pid()] = 1; }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "more than once") != NULL);
  release(r);
}

void test_map_shadowed_by_variable(test_suite_t *suite) {
  result r = analyze("map m: int[int];\n"
                     "probe p:e { m := 1; }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "declared map") != NULL);
  release(r);
}

void test_map_bare_name_rejected(test_suite_t *suite) {
  result r = analyze("map m: int[int];\n"
                     "probe p:e { out(\"%d\", m); }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "needs an index") != NULL);
  release(r);
}

void test_map_unknown_type(test_suite_t *suite) {
  result r = analyze("map m: int[foo];\nprobe p:e { }");

  ASSERT_TRUE(r.ctx->error_count >= 1);
  ASSERT_TRUE(strstr(first_message(r), "unknown type 'foo'") != NULL);
  release(r);
}

void test_map_unused_warning(test_suite_t *suite) {
  result r = analyze("map m: int[int];\nprobe p:e { a := 1; }");

  ASSERT_EQ(0, r.ctx->error_count);
  ASSERT_EQ(1, r.ctx->diag_count);
  ASSERT_EQ(SEMA_DIAG_WARNING, r.ctx->diags[0].severity);
  ASSERT_TRUE(strstr(first_message(r), "never used") != NULL);
  release(r);
}

/* Statement contexts */

void test_if_condition_type(test_suite_t *suite) {
  result r = analyze("probe p:e { if (comm()) { out(\"x\"); } }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "if condition must be int") != NULL);
  release(r);
}

void test_unroll_bounds(test_suite_t *suite) {
  result r = analyze("probe p:e { unroll 0 { out(\"x\"); } }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "unroll count") != NULL);
  release(r);

  r = analyze("probe p:e { unroll 600 { out(\"x\"); } }");
  ASSERT_EQ(1, r.ctx->error_count);
  release(r);

  r = analyze("probe p:e { unroll 8 { out(\"x\"); } }");
  ASSERT_EQ(0, r.ctx->error_count);
  release(r);
}

void test_for_range_binds_int_variable(test_suite_t *suite) {
  result r = analyze("probe p:e { for (i : 0..3) { out(\"%d\", i); } }");
  const node_t *loop = first_stmt(r);

  ASSERT_EQ(0, r.ctx->error_count);
  ASSERT_EQ(NODE_FOR, loop->type);
  ASSERT_EQ(SEMA_TYPE_INT, sema_type_of(r.ctx, loop->for_loop.var).kind);
  release(r);
}

void test_for_variable_outlives_the_loop(test_suite_t *suite) {
  /* Scopes are flat, so the name stays visible after the loop. */
  result r = analyze("probe p:e { for (i : 0..3) { } out(\"%d\", i); }");

  ASSERT_EQ(0, r.ctx->error_count);
  release(r);
}

void test_for_rebinds_existing_int_variable(test_suite_t *suite) {
  result r =
      analyze("probe p:e { i := 1; for (i : 0..2) { out(\"%d\", i); } }");

  ASSERT_EQ(0, r.ctx->error_count);
  release(r);

  /* Two loops may share the name: one slot, one type. */
  r = analyze("probe p:e { for (i : 0..2) { } for (i : 0..3) { } }");
  ASSERT_EQ(0, r.ctx->error_count);
  release(r);
}

void test_for_variable_must_be_int(test_suite_t *suite) {
  result r = analyze("probe p:e { s := \"abc\"; for (s : 0..2) { } }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "a for variable must be int") != NULL);
  release(r);
}

void test_for_range_bounds_must_be_int(test_suite_t *suite) {
  result r = analyze("probe p:e { for (i : \"a\"..3) { } }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "for range start must be int") != NULL);
  release(r);

  r = analyze("probe p:e { for (i : 0..comm()) { } }");
  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "for range end must be int") != NULL);
  release(r);

  r = analyze("probe p:e { n := 4; for (i : 0..n) { } }");
  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "dynamic bounds") != NULL);
  release(r);
}

void test_for_negative_and_empty_ranges(test_suite_t *suite) {
  result r = analyze("probe p:e { for (i : -2..2) { out(\"%d\", i); } }");

  ASSERT_EQ(0, r.ctx->error_count);
  release(r);

  r = analyze("probe p:e { for (i : 5..0) { } }");
  ASSERT_EQ(0, r.ctx->error_count);
  release(r);
}

void test_for_wide_constant_range_warns(test_suite_t *suite) {
  result r = analyze("probe p:e { for (i : 0..100000) { } }");

  ASSERT_EQ(0, r.ctx->error_count);
  ASSERT_EQ(1, r.ctx->diag_count);
  ASSERT_TRUE(strstr(first_message(r), "runs 100000 times") != NULL);
  release(r);

  /* A small range is silent. */
  r = analyze("probe p:e { for (i : 0..16) { } }");
  ASSERT_EQ(0, r.ctx->diag_count);
  release(r);
}

void test_for_over_map_reports_unsupported(test_suite_t *suite) {
  result r = analyze("map m: int[int]; probe p:e { for (kv : m) { } }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "only a range is supported") != NULL);
  release(r);
}

void test_for_variable_cannot_be_a_map(test_suite_t *suite) {
  result r = analyze("map i: int[int]; probe p:e { for (i : 0..2) { } }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "declared map") != NULL);
  release(r);
}

void test_for_nested_same_variable(test_suite_t *suite) {
  result r = analyze("probe p:e { for (i : 0..2) { for (i : 0..3) { } } }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "enclosing loop") != NULL);
  release(r);

  r = analyze("probe p:e { for (i : 0..2) { for (j : 0..3) {"
              " out(\"%d %d\", i, j); } } }");
  ASSERT_EQ(0, r.ctx->error_count);
  release(r);
}

void test_for_nesting_limit(test_suite_t *suite) {
  result r = analyze("probe p:e { for (a : 0..2) { for (b : 0..2) {"
                     " for (c : 0..2) { for (d : 0..2) { } } } } }");

  ASSERT_EQ(0, r.ctx->error_count);
  release(r);

  r = analyze(
      "probe p:e { for (a : 0..2) { for (b : 0..2) {"
      " for (c : 0..2) { for (d : 0..2) { for (e : 0..2) { } } } } } }");
  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "nest at most") != NULL);
  release(r);
}

void test_cast_only_in_kprobe(test_suite_t *suite) {
  result r = analyze("kprobe f { sk := (sk_buff*) arg0; }");

  ASSERT_EQ(0, r.ctx->error_count);
  ASSERT_EQ(SEMA_TYPE_PTR, expr_type(r).kind);
  ASSERT_STR_EQ("sk_buff", expr_type(r).pointee);
  release(r);

  r = analyze("probe p:e { sk := (sk_buff*) arg0; }");
  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "only available in a kprobe") != NULL);
  release(r);
}

void test_cast_source_form(test_suite_t *suite) {
  result r = analyze("kprobe f { sk := (sk_buff*) regs; }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "arg0..arg9") != NULL);
  release(r);
}

void test_args_outside_tracepoint(test_suite_t *suite) {
  result r = analyze("kprobe f { a := args->len; }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "only available in a tracepoint") !=
              NULL);
  release(r);
}

void test_args_field_reports_unsupported(test_suite_t *suite) {
  /* No kernel type provider is installed in this suite. */
  result r = analyze("probe p:e { a := args->len; }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_EQ(SEMA_DIAG_UNSUPPORTED, r.ctx->diags[0].category);
  ASSERT_TRUE(strstr(first_message(r), "kernel type provider") != NULL);
  release(r);
}

/* Diagnostics carry usable positions and never write into the AST. */

void test_diagnostic_position(test_suite_t *suite) {
  result r = analyze("probe p:e {\n  a := 1;\n  out(\"%d\", nope);\n}");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_EQ(3, r.ctx->diags[0].pos.line);
  ASSERT_EQ(13, r.ctx->diags[0].pos.column);
  release(r);
}

void test_multiple_errors_collected(test_suite_t *suite) {
  result r = analyze("probe p:e { a := nope(); b := also_missing(); }");

  ASSERT_EQ(2, r.ctx->error_count);
  ASSERT_EQ(2, r.ctx->diag_count);
  release(r);
}

/* Record layout for the backend */

void test_record_layout_scalars(test_suite_t *suite) {
  result r = analyze("probe p:e { out(\"%d %d\", pid(), cpu()); }");
  const sema_record *rec;

  ASSERT_EQ(0, r.ctx->error_count);
  ASSERT_EQ(1, r.ctx->record_count);

  rec = &r.ctx->records[0];
  ASSERT_EQ(2, rec->count);
  ASSERT_EQ(16, rec->size);
  ASSERT_EQ(0, rec->fields[0].offset);
  ASSERT_EQ(8, rec->fields[0].size);
  ASSERT_EQ('d', rec->fields[0].conversion);
  ASSERT_EQ(8, rec->fields[1].offset);
  ASSERT_EQ(8, rec->fields[1].size);
  release(r);
}

void test_record_layout_string_alignment(test_suite_t *suite) {
  result r = analyze("probe p:e { out(\"%s %d %s\", comm(), pid(), \"ab\"); }");
  const sema_record *rec;

  ASSERT_EQ(0, r.ctx->error_count);
  rec = &r.ctx->records[0];

  ASSERT_EQ(3, rec->count);
  /* comm() occupies 16 bytes, "ab" is 3 bytes rounded up to 8. */
  ASSERT_EQ(16, rec->fields[0].size);
  ASSERT_EQ(16, rec->fields[1].offset);
  ASSERT_EQ(8, rec->fields[1].size);
  ASSERT_EQ(24, rec->fields[2].offset);
  ASSERT_EQ(8, rec->fields[2].size);
  ASSERT_EQ(32, rec->size);
  release(r);
}

void test_record_lookup_by_call(test_suite_t *suite) {
  result r = analyze("probe p:e { out(\"%d\", pid()); out(\"%s\", comm()); }");
  const node_t *second = first_stmt(r)->next;
  const sema_record *rec;

  ASSERT_EQ(2, r.ctx->record_count);

  rec = sema_find_record(r.ctx, second);
  ASSERT_NOT_NULL(rec);
  ASSERT_EQ(1, rec->count);
  ASSERT_EQ('s', rec->fields[0].conversion);
  release(r);
}

void test_record_skipped_on_error(test_suite_t *suite) {
  result r = analyze("probe p:e { out(\"%s\", pid()); }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_EQ(0, r.ctx->record_count);
  release(r);
}

void test_stack_budget(test_suite_t *suite) {
  /* 40 int locals need 320 bytes and fit. */
  result r = analyze("probe p:e {"
                     " a0:=1; a1:=1; a2:=1; a3:=1; a4:=1; a5:=1; a6:=1; a7:=1;"
                     " a8:=1; a9:=1; a10:=1; a11:=1; a12:=1; a13:=1; a14:=1;"
                     " a15:=1; a16:=1; a17:=1; a18:=1; a19:=1; a20:=1; a21:=1;"
                     " a22:=1; a23:=1; a24:=1; a25:=1; a26:=1; a27:=1; a28:=1;"
                     " a29:=1; a30:=1; a31:=1; a32:=1; a33:=1; a34:=1; a35:=1;"
                     " a36:=1; a37:=1; a38:=1; a39:=1;"
                     " out(\"%d\", a0);"
                     "}");

  ASSERT_EQ(0, r.ctx->error_count);
  release(r);

  /* 70 int locals need 560 bytes and exceed the 512-byte budget. */
  r = analyze("probe p:e {"
              " a0:=1; a1:=1; a2:=1; a3:=1; a4:=1; a5:=1; a6:=1; a7:=1; a8:=1;"
              " a9:=1; a10:=1; a11:=1; a12:=1; a13:=1; a14:=1; a15:=1; a16:=1;"
              " a17:=1; a18:=1; a19:=1; a20:=1; a21:=1; a22:=1; a23:=1; a24:=1;"
              " a25:=1; a26:=1; a27:=1; a28:=1; a29:=1; a30:=1; a31:=1; a32:=1;"
              " a33:=1; a34:=1; a35:=1; a36:=1; a37:=1; a38:=1; a39:=1; a40:=1;"
              " a41:=1; a42:=1; a43:=1; a44:=1; a45:=1; a46:=1; a47:=1; a48:=1;"
              " a49:=1; a50:=1; a51:=1; a52:=1; a53:=1; a54:=1; a55:=1; a56:=1;"
              " a57:=1; a58:=1; a59:=1; a60:=1; a61:=1; a62:=1; a63:=1; a64:=1;"
              " a65:=1; a66:=1; a67:=1; a68:=1; a69:=1;"
              " out(\"%d\", a0);"
              "}");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "eBPF stack") != NULL);
  release(r);
}

void test_string_literal_limit(test_suite_t *suite) {
  char source[1024];
  result r;

  memset(source, 0, sizeof(source));
  strcpy(source, "probe p:e { s := \"");
  memset(source + strlen(source), 'x', 600);
  strcat(source, "\"; }");

  r = analyze(source);
  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "exceeds 512 bytes") != NULL);
  release(r);
}

void test_map_value_size_limit(test_suite_t *suite) {
  result r = analyze("map m: int[int] @array;\nprobe p:e { m[1] = 2; }");

  /* An array map with an int key is accepted. */
  ASSERT_EQ(0, r.ctx->error_count);
  ASSERT_EQ(SEMA_MAP_ARRAY, r.ctx->maps[0]->kind);
  release(r);

  r = analyze("map m: int[str] @array;\nprobe p:e { m[comm()] = 2; }");
  ASSERT_TRUE(r.ctx->error_count >= 1);
  ASSERT_TRUE(strstr(first_message(r), "array map needs an int key") != NULL);
  release(r);
}

void test_record_field_references_argument(test_suite_t *suite) {
  result r = analyze("probe p:e { n := pid(); out(\"%d\", n); }");
  const sema_record *rec = &r.ctx->records[0];

  /* The field points at the variable expression, not at the declaration. */
  ASSERT_EQ(NODE_VAR, rec->fields[0].arg->type);
  ASSERT_STR_EQ("n", rec->fields[0].arg->name);
  ASSERT_EQ(SEMA_TYPE_INT, rec->fields[0].type.kind);
  release(r);
}

void test_ast_stays_unannotated(test_suite_t *suite) {
  result r = analyze("probe p:e { a := 1; }");
  const node_t *stmt = first_stmt(r);

  /* Semantic analysis must not write node annotations. */
  ASSERT_EQ(TYPE_SCRIPT, stmt->annot.type);
  ASSERT_EQ(0, stmt->annot.size);
  ASSERT_EQ(0, stmt->annot.addr);
  release(r);
}

TEST_SUITE(sema_tests) {
  TEST_CASE(scalar_declaration);
  TEST_CASE(string_declaration);
  TEST_CASE(undefined_variable);
  TEST_CASE(use_before_definition);
  TEST_CASE(duplicate_declaration);
  TEST_CASE(scopes_are_per_probe);
  TEST_CASE(assignment_requires_declaration);
  TEST_CASE(assignment_type_mismatch);

  TEST_CASE(builtin_int);
  TEST_CASE(builtin_comm);
  TEST_CASE(unknown_function);
  TEST_CASE(builtin_not_in_begin);
  TEST_CASE(strcmp_types);

  TEST_CASE(arithmetic_on_string);
  TEST_CASE(compare_mismatched);
  TEST_CASE(string_ordering_rejected);
  TEST_CASE(string_equality_allowed);
  TEST_CASE(division_by_zero);

  TEST_CASE(out_matching);
  TEST_CASE(out_type_mismatch);
  TEST_CASE(out_too_few_args);
  TEST_CASE(out_too_many_args);
  TEST_CASE(out_percent_literal);
  TEST_CASE(out_unsupported_conversion);
  TEST_CASE(out_requires_literal);

  TEST_CASE(map_declaration_and_use);
  TEST_CASE(undeclared_map);
  TEST_CASE(map_key_type);
  TEST_CASE(map_value_type);
  TEST_CASE(map_shared_between_probes);
  TEST_CASE(map_count_method);
  TEST_CASE(aggregation_maps_are_percpu);
  TEST_CASE(plain_maps_are_not_percpu);
  TEST_CASE(map_kind_names);
  TEST_CASE(map_kind_unknown_lists_the_kinds);
  TEST_CASE(percpu_map_rejects_str_value);
  TEST_CASE(map_hist_marks_the_map);
  TEST_CASE(map_hist_needs_int_key);
  TEST_CASE(map_hist_cannot_be_read);
  TEST_CASE(map_hist_cannot_be_assigned);
  TEST_CASE(map_aggregations_do_not_mix);
  TEST_CASE(map_count_needs_int_value);
  TEST_CASE(map_unknown_method);
  TEST_CASE(map_duplicate_declaration);
  TEST_CASE(map_shadowed_by_variable);
  TEST_CASE(map_bare_name_rejected);
  TEST_CASE(map_unknown_type);
  TEST_CASE(map_unused_warning);

  TEST_CASE(if_condition_type);
  TEST_CASE(unroll_bounds);
  TEST_CASE(for_range_binds_int_variable);
  TEST_CASE(for_variable_outlives_the_loop);
  TEST_CASE(for_rebinds_existing_int_variable);
  TEST_CASE(for_variable_must_be_int);
  TEST_CASE(for_range_bounds_must_be_int);
  TEST_CASE(for_negative_and_empty_ranges);
  TEST_CASE(for_wide_constant_range_warns);
  TEST_CASE(for_over_map_reports_unsupported);
  TEST_CASE(for_variable_cannot_be_a_map);
  TEST_CASE(for_nested_same_variable);
  TEST_CASE(for_nesting_limit);
  TEST_CASE(cast_only_in_kprobe);
  TEST_CASE(cast_source_form);
  TEST_CASE(args_outside_tracepoint);
  TEST_CASE(args_field_reports_unsupported);

  TEST_CASE(record_layout_scalars);
  TEST_CASE(record_layout_string_alignment);
  TEST_CASE(record_lookup_by_call);
  TEST_CASE(record_skipped_on_error);
  TEST_CASE(record_field_references_argument);
  TEST_CASE(stack_budget);
  TEST_CASE(string_literal_limit);
  TEST_CASE(map_value_size_limit);

  TEST_CASE(diagnostic_position);
  TEST_CASE(multiple_errors_collected);
  TEST_CASE(ast_stays_unannotated);
}

int main(int argc, char *argv[]) {
  test_suite_t *suite = test_suite_create("Semantic Analysis Tests");
  g_current_suite = suite;

  test_suite_sema_tests(suite);
  test_suite_print_results(suite);

  int exit_code = (suite->failed == 0) ? 0 : 1;
  test_suite_destroy(suite);
  return exit_code;
}
