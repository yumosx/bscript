#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ir.h"
#include "parser.h"
#include "sema.h"
#include "test_framework.h"

/* IR lowering and allocation tests; no kernel interaction. */

typedef struct fixture {
  sema_ctx *ctx;
  node_t *program;
  ir_program *prog;
} fixture;

static fixture build(const char *source) {
  lexer_t *lexer = lexer_init((char *)source);
  parser_t *parser = parser_init(lexer);
  fixture f = {0};

  f.program = parse_program(parser);
  if (!f.program) {
    fprintf(stderr, "test setup: parse failed: %s\n", parser_error(parser));
    parser_destroy(parser);
    return f;
  }
  parser_destroy(parser);

  f.ctx = sema_ctx_create();
  sema_analyze(f.ctx, f.program);
  if (f.ctx->error_count) {
    sema_diag_print(f.ctx, "<test>", stderr);
    return f;
  }

  {
    node_t *probe = f.program;

    /* Skip map declarations: lowering works on one probe at a time. */
    while (probe && probe->type == NODE_MAP_DECL)
      probe = probe->next;

    if (!probe)
      return f;

    f.prog = ir_program_create(probe);
    ir_lower(f.prog, f.ctx);
  }
  return f;
}

static fixture build_allocated(const char *source) {
  fixture f = build(source);

  if (f.prog)
    ir_allocate(f.prog);
  return f;
}

static void release(fixture f) {
  ir_program_destroy(f.prog);
  sema_ctx_destroy(f.ctx);
  free_node_list(f.program);
}

static size_t count_op(fixture f, ir_op op) {
  size_t i, n = 0;

  for (i = 0; i < f.prog->count; i++) {
    if (f.prog->insns[i].op == op)
      n++;
  }

  return n;
}

static const ir_insn *find_op(fixture f, ir_op op) {
  size_t i;

  for (i = 0; i < f.prog->count; i++) {
    if (f.prog->insns[i].op == op)
      return &f.prog->insns[i];
  }

  return NULL;
}

static ir_value *find_named(fixture f, const char *name) {
  size_t i;

  for (i = 0; i < f.prog->value_count; i++) {
    if (f.prog->values[i]->name && strcmp(f.prog->values[i]->name, name) == 0)
      return f.prog->values[i];
  }

  return NULL;
}

/* Lowering */

void test_lower_constant_fold(test_suite_t *suite) {
  fixture f = build("probe p:e { a := 1 + 2; }");
  const ir_insn *insn;

  ASSERT_NOT_NULL(f.prog);
  /* 1 + 2 folds into a single immediate load. */
  ASSERT_EQ(0, count_op(f, IR_ALU));

  insn = find_op(f, IR_LOAD_IMM);
  ASSERT_NOT_NULL(insn);
  ASSERT_EQ(3, insn->imm);
  release(f);
}

void test_lower_arithmetic(test_suite_t *suite) {
  fixture f = build("probe p:e { a := pid(); b := a + 1; }");

  ASSERT_NOT_NULL(f.prog);
  ASSERT_EQ(1, count_op(f, IR_HELPER));
  ASSERT_EQ(1, count_op(f, IR_ALU));
  ASSERT_EQ(1, count_op(f, IR_EXIT));
  release(f);
}

void test_lower_live_ranges(test_suite_t *suite) {
  fixture f = build("probe p:e { a := pid(); b := a + 1; c := a * 2; }");
  ir_value *a;

  ASSERT_NOT_NULL(f.prog);
  a = find_named(f, "a");
  ASSERT_NOT_NULL(a);
  ASSERT_TRUE(a->def_index >= 0);
  ASSERT_TRUE(a->last_use > a->def_index);
  release(f);
}

void test_lower_if(test_suite_t *suite) {
  fixture f =
      build("probe p:e { a := 0; if (pid()) { a = 1; } else { a = 2; } }");

  ASSERT_NOT_NULL(f.prog);
  ASSERT_EQ(1, count_op(f, IR_JMP_FALSE));
  ASSERT_EQ(1, count_op(f, IR_JMP));
  ASSERT_EQ(2, count_op(f, IR_LABEL));
  release(f);
}

void test_lower_map_update(test_suite_t *suite) {
  fixture f = build("map m: int[int];\nprobe p:e { m[1] = 2; }");

  ASSERT_NOT_NULL(f.prog);
  ASSERT_EQ(1, count_op(f, IR_MAP_UPDATE));
  ASSERT_EQ(1, f.prog->map_count);
  ASSERT_EQ(-1, f.prog->maps[0]->fd);
  release(f);
}

void test_lower_output_record(test_suite_t *suite) {
  fixture f = build("probe p:e { out(\"%d %d\", pid(), cpu()); }");

  ASSERT_NOT_NULL(f.prog);
  ASSERT_EQ(2, count_op(f, IR_STORE));
  ASSERT_EQ(1, count_op(f, IR_EMIT));
  release(f);
}

void test_lower_strcmp(test_suite_t *suite) {
  fixture f = build("probe p:e { a := strcmp(comm(), \"bash\"); }");
  const ir_insn *insn;

  ASSERT_NOT_NULL(f.prog);
  insn = find_op(f, IR_STRCMP);
  ASSERT_NOT_NULL(insn);

  /* comm() is 16 bytes and the literal 5, so five bytes are compared. */
  ASSERT_EQ(5, insn->size);
  ASSERT_EQ(SEMA_TYPE_STR, insn->lhs->type.kind);
  ASSERT_EQ(SEMA_TYPE_STR, insn->rhs->type.kind);
  ASSERT_EQ(SEMA_TYPE_INT, insn->dst->type.kind);

  /* Only comm() still reaches a helper: the comparison is inline code. */
  ASSERT_EQ(1, count_op(f, IR_HELPER));
  release(f);
}

void test_lower_strcmp_keeps_strings_in_frame(test_suite_t *suite) {
  fixture f = build_allocated("probe p:e { a := strcmp(comm(), \"bash\"); }");
  const ir_insn *insn = find_op(f, IR_STRCMP);

  ASSERT_NOT_NULL(insn);
  ASSERT_EQ(IR_LOC_STACK, insn->lhs->loc_kind);
  ASSERT_EQ(IR_LOC_STACK, insn->rhs->loc_kind);
  /* The result is a scalar, so a register is allowed. */
  ASSERT_TRUE(insn->dst->loc_kind == IR_LOC_REG ||
              insn->dst->loc_kind == IR_LOC_STACK);
  release(f);
}

void test_lower_strcmp_compares_the_whole_short_side(test_suite_t *suite) {
  /*
   * Two 100-byte literals: nothing shortens the comparison, so all 101 bytes,
   * the NUL included, take part. This is the length rule bpftrace applies.
   */
  char left[101], right[101], source[256];
  fixture f;
  const ir_insn *insn;

  memset(left, 'a', 100);
  left[100] = '\0';
  memset(right, 'b', 100);
  right[100] = '\0';
  snprintf(source, sizeof(source), "probe p:e { a := strcmp(\"%s\", \"%s\"); }",
           left, right);

  f = build(source);
  ASSERT_NOT_NULL(f.prog);
  insn = find_op(f, IR_STRCMP);
  ASSERT_NOT_NULL(insn);
  ASSERT_EQ(101, insn->size);
  release(f);
}

void test_lower_for_back_edge(test_suite_t *suite) {
  fixture f = build("probe p:e { for (i : 0..3) { out(\"%d\", i); } }");
  const ir_insn *test = NULL, *jmp = NULL;
  size_t i, check = 0, back = 0;

  ASSERT_NOT_NULL(f.prog);
  /* One test at the header, one exit and one back edge. */
  ASSERT_EQ(2, count_op(f, IR_LABEL));
  ASSERT_EQ(1, count_op(f, IR_JMP_FALSE));
  ASSERT_EQ(1, count_op(f, IR_JMP));

  for (i = 0; i < f.prog->count; i++) {
    const ir_insn *insn = &f.prog->insns[i];

    if (insn->op == IR_CMP)
      test = insn;
    if (insn->op == IR_JMP)
      jmp = insn;
  }

  ASSERT_NOT_NULL(test);
  ASSERT_NOT_NULL(jmp);
  ASSERT_EQ(BPF_JSLT, test->imm);

  /* The back edge points at the header, so the offset is negative. */
  for (i = 0; i < f.prog->count; i++) {
    if (f.prog->insns[i].op == IR_LABEL && f.prog->insns[i].imm == jmp->imm)
      check = i;
    if (&f.prog->insns[i] == jmp)
      back = i;
  }

  ASSERT_TRUE(check < back);
  release(f);
}

void test_lower_for_negative_range(test_suite_t *suite) {
  fixture f = build("probe p:e { for (i : -2..2) { out(\"%d\", i); } }");
  bool found_start = false;
  const ir_insn *cmp = NULL;
  size_t i;

  ASSERT_NOT_NULL(f.prog);
  for (i = 0; i < f.prog->count; i++) {
    if (f.prog->insns[i].op == IR_LOAD_IMM && f.prog->insns[i].imm == -2)
      found_start = true;
    if (f.prog->insns[i].op == IR_CMP)
      cmp = &f.prog->insns[i];
  }
  ASSERT_TRUE(found_start);
  ASSERT_NOT_NULL(cmp);
  ASSERT_EQ(BPF_JSLT, cmp->imm);
  release(f);
}

void test_lower_for_uses_64_bit_bound(test_suite_t *suite) {
  fixture f = build("probe p:e { for (i : 0..2147483648) { } }");
  const ir_insn *cmp = NULL;
  size_t i;

  ASSERT_NOT_NULL(f.prog);
  for (i = 0; i < f.prog->count; i++) {
    if (f.prog->insns[i].op == IR_CMP)
      cmp = &f.prog->insns[i];
  }
  ASSERT_NOT_NULL(cmp);
  ASSERT_EQ(IR_LOC_IMM, cmp->rhs->loc_kind);
  ASSERT_EQ(2147483648LL, cmp->rhs->imm);
  release(f);
}

void test_lower_for_emits_body_once(test_suite_t *suite) {
  /* The trip count is checked at run time, so the body is emitted once. */
  fixture f = build("probe p:e { for (i : 0..100) { out(\"%d\", i); } }");

  ASSERT_NOT_NULL(f.prog);
  ASSERT_EQ(1, count_op(f, IR_EMIT));
  release(f);
}

void test_lower_for_pins_loop_variable(test_suite_t *suite) {
  fixture f =
      build_allocated("probe p:e { for (i : 0..3) { out(\"%d\", i); } }");
  ir_value *var = find_named(f, "i");

  ASSERT_NOT_NULL(f.prog);
  ASSERT_NOT_NULL(var);
  ASSERT_TRUE(var->needs_address);
  ASSERT_EQ(IR_LOC_STACK, var->loc_kind);
  release(f);
}

void test_lower_for_pins_variables_of_the_body(test_suite_t *suite) {
  fixture f =
      build_allocated("probe p:e { s := 0; for (i : 0..3) { s = s + i; }"
                      " out(\"%d\", s); }");
  ir_value *sum = find_named(f, "s");

  ASSERT_NOT_NULL(f.prog);
  ASSERT_NOT_NULL(sum);
  /* `s` is live across the back edge, so it keeps its frame slot. */
  ASSERT_TRUE(sum->needs_address);
  ASSERT_EQ(IR_LOC_STACK, sum->loc_kind);

  /* The value written by the last iteration is what the exit reads. */
  ASSERT_EQ(1, count_op(f, IR_EMIT));
  release(f);
}

void test_lower_for_nested(test_suite_t *suite) {
  fixture f = build("probe p:e { for (i : 0..2) { for (j : 0..2) {"
                    " out(\"%d %d\", i, j); } } }");

  ASSERT_NOT_NULL(f.prog);
  ASSERT_EQ(2, count_op(f, IR_JMP));
  ASSERT_EQ(4, count_op(f, IR_LABEL));
  ASSERT_EQ(1, count_op(f, IR_EMIT));
  release(f);
}

/* Allocation */

void test_alloc_stack_slot(test_suite_t *suite) {
  /* `a` is used after the out() call, so it must survive a helper call. */
  fixture f =
      build_allocated("probe p:e { a := pid(); out(\"%d\", cpu()); b := a; }");
  ir_value *a;

  ASSERT_NOT_NULL(f.prog);
  a = find_named(f, "a");
  ASSERT_NOT_NULL(a);
  ASSERT_EQ(IR_LOC_STACK, a->loc_kind);
  /* The record staging area occupies the first slot; `a` follows it. */
  ASSERT_TRUE(a->offset < 0);
  ASSERT_TRUE((-a->offset) % 8 == 0);
  ASSERT_TRUE(f.prog->stack_used >= 8);
  ASSERT_TRUE(f.prog->stack_used <= 512);
  release(f);
}

void test_alloc_register_for_short_range(test_suite_t *suite) {
  fixture f = build_allocated("probe p:e { a := 1; b := a + 2; }");
  ir_value *a;

  ASSERT_NOT_NULL(f.prog);
  a = find_named(f, "a");
  ASSERT_NOT_NULL(a);
  /* No call crosses a's live range, so a register is allowed. */
  ASSERT_EQ(IR_LOC_REG, a->loc_kind);
  ASSERT_EQ(6, a->reg);
  release(f);
}

void test_alloc_immediates_take_no_space(test_suite_t *suite) {
  fixture f = build_allocated("probe p:e { a := 1 + 2; }");

  ASSERT_NOT_NULL(f.prog);
  /* The folded constant never needs a stack slot. */
  ASSERT_EQ(0, f.prog->stack_used);
  release(f);
}

void test_alloc_string_uses_stack(test_suite_t *suite) {
  fixture f = build_allocated("probe p:e { s := \"abc\"; out(\"%s\", s); }");
  ir_value *s;

  ASSERT_NOT_NULL(f.prog);
  s = find_named(f, "s");
  ASSERT_NOT_NULL(s);
  ASSERT_EQ(IR_LOC_STACK, s->loc_kind);

  /* "abc" needs 4 bytes, rounded up to an 8-byte aligned slot. */
  ASSERT_TRUE(s->offset < 0);
  ASSERT_TRUE((-s->offset) % 8 == 0);
  release(f);
}

void test_alloc_spill_on_pressure(test_suite_t *suite) {
  fixture f = build_allocated("probe p:e {"
                              " a := pid();"
                              " b := a + 1;"
                              " c := a + 2;"
                              " d := a + 3;"
                              " e := a + 4;"
                              " f := b + c + d + e;"
                              "}");
  size_t i, on_stack = 0;

  ASSERT_NOT_NULL(f.prog);

  /* No more than three values may occupy a register at the same program
   * point. Check this per instruction rather than in total. */
  for (i = 0; i < f.prog->count; i++) {
    size_t j, live_regs = 0;

    for (j = 0; j < f.prog->value_count; j++) {
      ir_value *v = f.prog->values[j];

      if (v->loc_kind != IR_LOC_REG)
        continue;
      if ((int)i < v->def_index || (int)i > v->last_use)
        continue;

      live_regs++;
      ASSERT_TRUE(v->reg == 6 || v->reg == 7 || v->reg == 8);
    }

    ASSERT_TRUE(live_regs <= 3);
  }

  for (i = 0; i < f.prog->value_count; i++) {
    if (f.prog->values[i]->loc_kind == IR_LOC_STACK)
      on_stack++;
  }

  ASSERT_TRUE(on_stack > 0);
  release(f);
}

void test_alloc_within_budget(test_suite_t *suite) {
  fixture f = build_allocated("probe p:e {"
                              " a := pid();"
                              " b := comm();"
                              " out(\"%d %s\", a, b);"
                              "}");

  ASSERT_NOT_NULL(f.prog);
  ASSERT_TRUE(f.prog->stack_used > 0);
  ASSERT_TRUE(f.prog->stack_used <= 512);
  release(f);
}

TEST_SUITE(ir_tests) {
  TEST_CASE(lower_constant_fold);
  TEST_CASE(lower_arithmetic);
  TEST_CASE(lower_live_ranges);
  TEST_CASE(lower_if);
  TEST_CASE(lower_map_update);
  TEST_CASE(lower_output_record);
  TEST_CASE(lower_strcmp);
  TEST_CASE(lower_strcmp_keeps_strings_in_frame);
  TEST_CASE(lower_strcmp_compares_the_whole_short_side);
  TEST_CASE(lower_for_back_edge);
  TEST_CASE(lower_for_negative_range);
  TEST_CASE(lower_for_uses_64_bit_bound);
  TEST_CASE(lower_for_emits_body_once);
  TEST_CASE(lower_for_pins_loop_variable);
  TEST_CASE(lower_for_pins_variables_of_the_body);
  TEST_CASE(lower_for_nested);

  TEST_CASE(alloc_stack_slot);
  TEST_CASE(alloc_register_for_short_range);
  TEST_CASE(alloc_immediates_take_no_space);
  TEST_CASE(alloc_string_uses_stack);
  TEST_CASE(alloc_spill_on_pressure);
  TEST_CASE(alloc_within_budget);
}

int main(int argc, char *argv[]) {
  test_suite_t *suite = test_suite_create("IR Tests");
  g_current_suite = suite;

  test_suite_ir_tests(suite);
  test_suite_print_results(suite);

  int exit_code = (suite->failed == 0) ? 0 : 1;
  test_suite_destroy(suite);
  return exit_code;
}
