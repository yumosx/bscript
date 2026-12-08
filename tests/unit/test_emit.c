#include <linux/bpf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bpf_program.h"
#include "ir.h"
#include "kernel_types.h"
#include "memory.h"
#include "parser.h"
#include "sema.h"
#include "test_framework.h"

/* Instruction emission tests. The generated stream is inspected directly. */

typedef struct fixture {
  sema_ctx *ctx;
  node_t *program;
  ir_program *prog;
  ebpf_t *code;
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

    while (probe && probe->type == NODE_MAP_DECL)
      probe = probe->next;

    f.prog = ir_program_create(probe);
  }

  ir_lower(f.prog, f.ctx);
  ir_allocate(f.prog);

  f.code = ebpf_new();
  ir_emit_program(f.code, f.prog, 42); /* a stand-in ring buffer map fd */

  return f;
}

static void release(fixture f) {
  free(f.code);
  ir_program_destroy(f.prog);
  sema_ctx_destroy(f.ctx);
  free_node_list(f.program);
}

static size_t length(fixture f) {
  return (size_t)(f.code->ip - f.code->prog);
}

static size_t count_calls(fixture f, int helper) {
  size_t i, n = 0;

  for (i = 0; i < length(f); i++) {
    if (f.code->prog[i].code == (BPF_JMP | BPF_CALL) &&
        f.code->prog[i].imm == helper)
      n++;
  }

  return n;
}

static bool has_exit(fixture f) {
  size_t i;

  for (i = 0; i < length(f); i++) {
    if (f.code->prog[i].code == (BPF_JMP | BPF_EXIT))
      return true;
  }

  return false;
}

void test_emit_simple_arithmetic(test_suite_t *suite) {
  fixture f = build("probe p:e { a := pid(); b := a + 1; }");

  ASSERT_NOT_NULL(f.prog);
  ASSERT_TRUE(length(f) > 0);
  ASSERT_EQ(1, count_calls(f, 14)); /* get_current_pid_tgid */
  ASSERT_TRUE(has_exit(f));

  /* R0 must be zeroed before exit. */
  ASSERT_EQ(BPF_ALU64 | BPF_MOV | BPF_K, f.code->prog[length(f) - 2].code);
  ASSERT_EQ(0, f.code->prog[length(f) - 2].imm);
  release(f);
}

void test_emit_immediate_load(test_suite_t *suite) {
  fixture f = build("probe p:e { a := 42; }");
  bool found = false;
  size_t i;

  ASSERT_NOT_NULL(f.prog);

  for (i = 0; i < length(f); i++) {
    if (f.code->prog[i].code == (BPF_ALU64 | BPF_MOV | BPF_K) &&
        f.code->prog[i].imm == 42)
      found = true;
  }

  ASSERT_TRUE(found);
  release(f);
}

void test_emit_jump_offsets(test_suite_t *suite) {
  fixture f =
      build("probe p:e { a := 0; if (pid()) { a = 1; } else { a = 2; } }");
  size_t i, jumps = 0;

  ASSERT_NOT_NULL(f.prog);

  for (i = 0; i < length(f); i++) {
    uint8_t code = f.code->prog[i].code;

    if ((code & BPF_JMP) != BPF_JMP || code == (BPF_JMP | BPF_CALL) ||
        code == (BPF_JMP | BPF_EXIT))
      continue;

    jumps++;
    /* Every conditional jump must land forward, inside the stream. */
    if (code == (BPF_JMP | BPF_JA | BPF_K) || (code & 0xf0) == BPF_JEQ) {
      ASSERT_TRUE(f.code->prog[i].off > 0);
      ASSERT_TRUE(i + 1 + (size_t)f.code->prog[i].off < length(f));
    }
  }

  ASSERT_TRUE(jumps >= 2); /* the if jump plus the else skip */
  release(f);
}

void test_emit_map_update_uses_pseudo_fd(test_suite_t *suite) {
  fixture f = build("map m: int[int];\nprobe p:e { m[1] = 2; }");
  bool found = false;
  size_t i;

  ASSERT_NOT_NULL(f.prog);

  for (i = 0; i < length(f); i++) {
    if (f.code->prog[i].code == (BPF_LD | BPF_DW | BPF_IMM) &&
        f.code->prog[i].src_reg == BPF_PSEUDO_MAP_FD) {
      found = true;
      /* The pseudo map load is a two-instruction sequence. */
      ASSERT_EQ(0, f.code->prog[i + 1].code);
    }
  }

  ASSERT_TRUE(found);
  ASSERT_EQ(1, count_calls(f, BPF_FUNC_map_update_elem));
  release(f);
}

void test_emit_map_lookup_checks_null(test_suite_t *suite) {
  fixture f = build("map m: int[int];\nprobe p:e { a := m[1]; }");
  bool found_null_check = false;
  size_t i;

  ASSERT_NOT_NULL(f.prog);

  for (i = 0; i < length(f); i++) {
    if (f.code->prog[i].code == (BPF_JMP | BPF_JEQ | BPF_K) &&
        f.code->prog[i].dst_reg == BPF_REG_0 && f.code->prog[i].imm == 0)
      found_null_check = true;
  }

  ASSERT_EQ(1, count_calls(f, BPF_FUNC_map_lookup_elem));
  ASSERT_TRUE(found_null_check);
  release(f);
}

void test_emit_ring_output(test_suite_t *suite) {
  fixture f = build("probe p:e { out(\"%d\", pid()); }");
  bool found_map = false;
  size_t i;

  ASSERT_NOT_NULL(f.prog);

  for (i = 0; i < length(f); i++) {
    if (f.code->prog[i].code == (BPF_LD | BPF_DW | BPF_IMM) &&
        f.code->prog[i].src_reg == BPF_PSEUDO_MAP_FD &&
        f.code->prog[i].imm == 42)
      found_map = true;
  }

  ASSERT_TRUE(found_map);
  ASSERT_EQ(1, count_calls(f, BPF_FUNC_ringbuf_output));
  release(f);
}

void test_emit_string_literal_zeroes_slot(test_suite_t *suite) {
  fixture f = build("probe p:e { s := \"ab\"; out(\"%s\", s); }");
  size_t i, zero_stores = 0;

  ASSERT_NOT_NULL(f.prog);

  for (i = 0; i < length(f); i++) {
    if (f.code->prog[i].code == (BPF_STX | BPF_SIZE(BPF_DW) | BPF_MEM))
      zero_stores++;
  }

  /* The slot is zeroed before the literal bytes are written. */
  ASSERT_TRUE(zero_stores > 0);
  release(f);
}

/* String field reads use probe_read_str and honour the storage kind. */

typedef struct fake_provider {
  int storage;
} fake_provider;

static int fake_tracepoint_field(void *priv, const char *event,
                                 const char *field, kernel_field *out) {
  fake_provider *fake = priv;

  (void)event;
  (void)field;

  out->kind = KERNEL_FIELD_STR;
  out->offset = 16;
  out->size = 8;
  out->string_storage = fake->storage;
  return 0;
}

static int fake_struct_field(void *priv, const char *name, const char *field,
                             kernel_field *out) {
  (void)priv;
  (void)name;
  (void)field;
  return -2;
}

static fixture build_with_storage(const char *source, int storage) {
  fake_provider *fake = xmalloc(sizeof(*fake));
  kernel_types *types = xcalloc(1, sizeof(*types));
  fixture f;

  fake->storage = storage;
  types->priv = fake;
  types->tracepoint_field = fake_tracepoint_field;
  types->struct_field = fake_struct_field;

  memset(&f, 0, sizeof(f));

  {
    lexer_t *lexer = lexer_init((char *)source);
    parser_t *parser = parser_init(lexer);

    f.program = parse_program(parser);
    parser_destroy(parser);
  }

  f.ctx = sema_ctx_create();
  sema_set_kernel_types(f.ctx, types);
  sema_analyze(f.ctx, f.program);

  f.prog = ir_program_create(f.program);
  ir_lower(f.prog, f.ctx);
  ir_allocate(f.prog);

  f.code = ebpf_new();
  ir_emit_program(f.code, f.prog, 42);

  free(types);
  free(fake);
  return f;
}

void test_emit_string_pointer_field(test_suite_t *suite) {
  fixture f = build_with_storage(
      "probe syscalls:sys_enter_open { s := args->filename; out(\"%s\", s); }",
      KERNEL_STRING_POINTER);
  size_t i;
  bool loaded_address = false;

  ASSERT_NOT_NULL(f.prog);
  ASSERT_EQ(0, f.ctx->error_count);

  /* A pointer field must load the address from the context first. */
  for (i = 0; i < length(f); i++) {
    if (f.code->prog[i].code == (BPF_LDX | BPF_SIZE(BPF_DW) | BPF_MEM) &&
        f.code->prog[i].src_reg == BPF_REG_9 && f.code->prog[i].off == 16)
      loaded_address = true;
  }

  ASSERT_TRUE(loaded_address);
  ASSERT_EQ(1, count_calls(f, BPF_FUNC_probe_read_str));
  release(f);
}

void test_emit_string_inline_field(test_suite_t *suite) {
  fixture f = build_with_storage(
      "probe syscalls:sys_enter_open { s := args->filename; out(\"%s\", s); }",
      KERNEL_STRING_INLINE);
  size_t i;
  bool computed_address = false;

  ASSERT_NOT_NULL(f.prog);

  /* An inline field computes ctx + offset instead of loading a pointer. */
  for (i = 0; i < length(f); i++) {
    if (f.code->prog[i].code == (BPF_ALU64 | BPF_ADD | BPF_K) &&
        f.code->prog[i].dst_reg == BPF_REG_3 && f.code->prog[i].imm == 16)
      computed_address = true;
  }

  ASSERT_TRUE(computed_address);
  ASSERT_EQ(1, count_calls(f, BPF_FUNC_probe_read_str));
  release(f);
}

TEST_SUITE(emit_tests) {
  TEST_CASE(emit_string_pointer_field);
  TEST_CASE(emit_string_inline_field);
  TEST_CASE(emit_simple_arithmetic);
  TEST_CASE(emit_immediate_load);
  TEST_CASE(emit_jump_offsets);
  TEST_CASE(emit_map_update_uses_pseudo_fd);
  TEST_CASE(emit_map_lookup_checks_null);
  TEST_CASE(emit_ring_output);
  TEST_CASE(emit_string_literal_zeroes_slot);
}

int main(int argc, char *argv[]) {
  test_suite_t *suite = test_suite_create("Emission Tests");
  g_current_suite = suite;

  test_suite_emit_tests(suite);
  test_suite_print_results(suite);

  int exit_code = (suite->failed == 0) ? 0 : 1;
  test_suite_destroy(suite);
  return exit_code;
}
