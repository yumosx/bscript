#include <linux/bpf.h>
#include <stdbool.h>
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
  ebpf_destroy(f.code);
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

void test_emit_for_back_edge(test_suite_t *suite) {
  fixture f = build("probe p:e { for (i : 0..3) { out(\"%d\", i); } }");
  long back = -1, header = -1, exit_target = -1;
  size_t i;

  ASSERT_NOT_NULL(f.prog);

  for (i = 0; i < length(f); i++) {
    const struct bpf_insn *insn = &f.code->prog[i];
    long next = (long)i + 1 + (long)insn->off;

    if (insn->code == (BPF_JMP | BPF_JA) && insn->off < 0) {
      ASSERT_EQ(-1, header); /* one loop, so one back edge */
      back = (long)i;
      header = next;
    } else if (insn->code == (BPF_JMP | BPF_JEQ | BPF_K) && insn->imm == 0) {
      exit_target = next; /* `cond == 0` leaves the loop */
    }
  }

  ASSERT_TRUE(back > 0);
  ASSERT_TRUE(header > 0 && header < back);
  /* The header reloads the counter from its frame slot and tests it. */
  ASSERT_EQ(BPF_LDX, f.code->prog[header].code & 0x07);
  /* The test is `i < end`, so the counter is compared as a signed value. */
  ASSERT_EQ(BPF_JMP | BPF_JSLT | BPF_K, f.code->prog[header + 1].code);
  ASSERT_EQ(3, f.code->prog[header + 1].imm);
  /* The exit lands after the back edge, never inside the body. */
  ASSERT_TRUE(exit_target > back);
  ASSERT_TRUE(exit_target < (long)length(f));
  /* The body is emitted once and runs per iteration. */
  ASSERT_EQ(1, count_calls(f, BPF_FUNC_ringbuf_output));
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

void test_emit_strcmp(test_suite_t *suite) {
  fixture f = build("probe p:e { a := strcmp(comm(), \"bash\"); }");
  size_t i, loads = 0, diffs = 0, ends = 0, skips = 0;

  ASSERT_NOT_NULL(f.prog);

  for (i = 0; i < length(f); i++) {
    const struct bpf_insn *insn = &f.code->prog[i];

    /* One byte of each string per compared position. */
    if (insn->code == (BPF_LDX | BPF_SIZE(BPF_B) | BPF_MEM) &&
        insn->src_reg == BPF_REG_10) {
      loads++;
      continue;
    }

    /* A mismatch jumps to the subtraction of the two bytes. */
    if (insn->code == (BPF_JMP | BPF_JNE | BPF_X) &&
        insn->dst_reg == BPF_REG_4 && insn->src_reg == BPF_REG_5) {
      const struct bpf_insn *target = &f.code->prog[i + 1 + insn->off];

      diffs++;
      ASSERT_EQ(BPF_ALU64 | BPF_MOV | BPF_X, target->code);
      ASSERT_EQ(BPF_REG_0, target->dst_reg);
      ASSERT_EQ(BPF_REG_4, target->src_reg);
    }

    /* Equal bytes: the shared NUL terminates the comparison with result 0. */
    if (insn->code == (BPF_JMP | BPF_JEQ | BPF_K) &&
        insn->dst_reg == BPF_REG_4 && insn->imm == 0) {
      const struct bpf_insn *target = &f.code->prog[i + 1 + insn->off];

      ends++;
      ASSERT_EQ(BPF_JMP | BPF_JA, target->code);
    }

    /* The equal path skips the subtraction and lands on the result store. */
    if (insn->code == (BPF_JMP | BPF_JA)) {
      const struct bpf_insn *target = &f.code->prog[i + 1 + insn->off];

      skips++;
      ASSERT_EQ(BPF_REG_0, target->src_reg);
      ASSERT_TRUE(target->code == (BPF_STX | BPF_SIZE(BPF_DW) | BPF_MEM) ||
                  target->code == (BPF_ALU64 | BPF_MOV | BPF_X));
    }
  }

  /* min(16, 5) bytes, two loads and two jumps each, and no helper. */
  ASSERT_EQ(10, loads);
  ASSERT_EQ(5, diffs);
  ASSERT_EQ(5, ends);
  ASSERT_EQ(1, skips);
  ASSERT_EQ(1, count_calls(f, BPF_FUNC_get_current_comm));
  release(f);
}

void test_emit_strcmp_literals(test_suite_t *suite) {
  fixture f = build("BEGIN { a := strcmp(\"abc\", \"abd\"); }");
  size_t i, loads = 0;

  ASSERT_NOT_NULL(f.prog);

  for (i = 0; i < length(f); i++) {
    if (f.code->prog[i].code == (BPF_LDX | BPF_SIZE(BPF_B) | BPF_MEM) &&
        f.code->prog[i].src_reg == BPF_REG_10)
      loads++;
  }

  /* Four bytes per side, the NUL included, and no helper at all. */
  ASSERT_EQ(8, loads);
  ASSERT_EQ(0, count_calls(f, BPF_FUNC_get_current_comm));
  release(f);
}

void test_emit_buffer_grows(test_suite_t *suite) {
  /*
   * More instructions than the kernel allows an unprivileged loader, and more
   * than the old fixed 4096-entry buffer held: the buffer must grow, and the
   * stream must stay intact across reallocation.
   */
  ebpf_t *code = ebpf_new();
  size_t i;

  for (i = 0; i < 5000; i++) {
    struct bpf_insn insn = {.code = BPF_JMP | BPF_EXIT, .imm = (int32_t)i};

    ebpf_emit(code, insn);
  }

  ASSERT_EQ(5000, ebpf_count(code));
  ASSERT_TRUE(code->capacity >= 5000);
  ASSERT_EQ(BPF_JMP | BPF_EXIT, code->prog[0].code);
  ASSERT_EQ(4999, code->prog[4999].imm);
  ebpf_destroy(code);
}

/* String field reads use probe_read_str and honour the storage kind. */

typedef struct fake_provider {
  int storage;
  bool struct_fields; /* resolve `ptr->field` for kprobe tests */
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
  fake_provider *fake = priv;

  (void)name;
  (void)field;

  if (!fake->struct_fields)
    return -2;

  memset(out, 0, sizeof(*out));
  out->kind = KERNEL_FIELD_INT;
  out->offset = 1152; /* an arbitrary struct offset */
  out->size = 4;
  out->is_signed = 1;
  return 0;
}

static fixture build_with_provider(const char *source, int storage,
                                   bool struct_fields) {
  fake_provider *fake = xmalloc(sizeof(*fake));
  kernel_types *types = xcalloc(1, sizeof(*types));
  fixture f;

  fake->storage = storage;
  fake->struct_fields = struct_fields;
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

static fixture build_with_storage(const char *source, int storage) {
  return build_with_provider(source, storage, false);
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

/*
 * Every stack access must stay inside the 512-byte frame. A store to r10+0 is
 * outside it and the verifier rejects the program.
 */
static bool stack_accesses_are_in_bounds(fixture f) {
  size_t i;

  for (i = 0; i < length(f); i++) {
    struct bpf_insn insn = f.code->prog[i];
    unsigned cls = BPF_CLASS(insn.code);

    if ((cls == BPF_STX || cls == BPF_ST) && insn.dst_reg == BPF_REG_10) {
      if (insn.off >= 0 || insn.off < -512)
        return false;
    }

    if (cls == BPF_LDX && insn.src_reg == BPF_REG_10) {
      if (insn.off >= 0 || insn.off < -512)
        return false;
    }
  }

  return true;
}

/* A constant key and its value each get their own frame slot. */
void test_emit_map_constant_key(test_suite_t *suite) {
  fixture f = build("map m: int[int];\nprobe p:e { m[7] = 1; }");
  int16_t offsets[8];
  size_t i, stores = 0;

  ASSERT_NOT_NULL(f.prog);
  ASSERT_TRUE(stack_accesses_are_in_bounds(f));
  ASSERT_EQ(1, count_calls(f, BPF_FUNC_map_update_elem));

  for (i = 0; i < length(f); i++) {
    struct bpf_insn insn = f.code->prog[i];

    if (insn.code == (BPF_STX | BPF_SIZE(BPF_DW) | BPF_MEM) &&
        insn.dst_reg == BPF_REG_10 && stores < 8)
      offsets[stores++] = insn.off;
  }

  ASSERT_TRUE(stores >= 2);
  ASSERT_TRUE(offsets[0] != offsets[1]);
  release(f);
}

/* A string key is copied into a slot as wide as the map declaration. */
void test_emit_map_string_key(test_suite_t *suite) {
  fixture f = build("map hits: int[str];\nprobe p:e { hits[comm()].count(); }");

  ASSERT_NOT_NULL(f.prog);
  ASSERT_TRUE(stack_accesses_are_in_bounds(f));
  ASSERT_EQ(1, count_calls(f, BPF_FUNC_map_lookup_elem));
  ASSERT_EQ(1, count_calls(f, BPF_FUNC_map_update_elem));
  release(f);
}

/* A missing key reads as 0: the miss path stores a zero into the value slot. */
void test_emit_map_lookup_zeroes_missing_key(test_suite_t *suite) {
  fixture f = build("map m: int[int];\nprobe p:e { a := m[1]; }");
  size_t i;

  ASSERT_NOT_NULL(f.prog);
  ASSERT_TRUE(stack_accesses_are_in_bounds(f));

  for (i = 0; i < length(f); i++) {
    struct bpf_insn insn = f.code->prog[i];

    if (insn.code != (BPF_JMP | BPF_JEQ | BPF_K) || insn.dst_reg != BPF_REG_0 ||
        insn.imm != 0)
      continue;

    {
      size_t target = i + 1 + (size_t)insn.off;

      /* The jump lands on the miss path, not past the value. */
      ASSERT_TRUE(target + 1 < length(f));
      ASSERT_EQ(BPF_ALU64 | BPF_MOV | BPF_K, f.code->prog[target].code);
      ASSERT_EQ(0, f.code->prog[target].imm);
      ASSERT_EQ(BPF_STX | BPF_SIZE(BPF_DW) | BPF_MEM,
                f.code->prog[target + 1].code);
      ASSERT_EQ(BPF_REG_10, f.code->prog[target + 1].dst_reg);
      release(f);
      return;
    }
  }

  ASSERT_TRUE(false);
  release(f);
}

/* `argN` reads the C ABI register from the saved `struct pt_regs`.
 * arg0 is rdi at offset 112; arg3 is rcx at 88, not r10 (the syscall ABI). */
void test_emit_kprobe_argument(test_suite_t *suite) {
  fixture f = build_with_provider(
      "kprobe dev_queue_xmit { sk := (sk_buff*) arg0; out(\"%d\", sk->len); }",
      KERNEL_STRING_INLINE, true);
  bool loaded = false;
  size_t i;

  ASSERT_NOT_NULL(f.prog);
  ASSERT_EQ(0, f.ctx->error_count);

  for (i = 0; i < length(f); i++) {
    if (f.code->prog[i].code == (BPF_LDX | BPF_SIZE(BPF_DW) | BPF_MEM) &&
        f.code->prog[i].src_reg == BPF_REG_9 && f.code->prog[i].off == 112)
      loaded = true;
  }

  ASSERT_TRUE(loaded);
  ASSERT_TRUE(stack_accesses_are_in_bounds(f));
  release(f);

  f = build_with_provider(
      "kprobe f { p := (sk_buff*) arg3; out(\"%d\", p->len); }",
      KERNEL_STRING_INLINE, true);
  ASSERT_NOT_NULL(f.prog);
  ASSERT_EQ(0, f.ctx->error_count);

  loaded = false;
  for (i = 0; i < length(f); i++) {
    if (f.code->prog[i].code == (BPF_LDX | BPF_SIZE(BPF_DW) | BPF_MEM) &&
        f.code->prog[i].src_reg == BPF_REG_9 && f.code->prog[i].off == 88)
      loaded = true;
    ASSERT_TRUE(f.code->prog[i].off != 56); /* never pt_regs.r10 */
  }

  ASSERT_TRUE(loaded);
  release(f);
}

/* BEGIN and END are ordinary probe bodies; user space runs them directly. */
void test_emit_begin_and_end(test_suite_t *suite) {
  fixture f = build("BEGIN { out(\"begin %d\", 1); }");

  ASSERT_NOT_NULL(f.prog);
  ASSERT_EQ(1, count_calls(f, BPF_FUNC_ringbuf_output));
  ASSERT_TRUE(has_exit(f));
  release(f);

  f = build("END { out(\"end %s\", \"done\"); }");
  ASSERT_NOT_NULL(f.prog);
  ASSERT_EQ(1, count_calls(f, BPF_FUNC_ringbuf_output));
  ASSERT_TRUE(has_exit(f));
  release(f);
}

/* Each probe gets its own scope, so BEGIN and END must not share one. */
void test_emit_begin_and_end_scopes(test_suite_t *suite) {
  fixture f = build("map c: int[int];\n"
                    "BEGIN { c[1].count(); }\n"
                    "END { c[2].count(); }");

  ASSERT_NOT_NULL(f.prog);
  ASSERT_EQ(2, f.ctx->scope_count); /* one per probe; maps live in global */
  /* The fixture compiles the first probe, which is BEGIN. */
  ASSERT_EQ(1, count_calls(f, BPF_FUNC_map_update_elem));
  release(f);
}

/* Integers are signed, so ordering comparisons must use the signed jumps. */
void test_emit_signed_ordering_jump(test_suite_t *suite) {
  fixture f = build("probe p:e { a := 0 - 5; if (a < 0) { out(\"neg\"); } }");
  bool signed_lt = false, unsigned_lt = false;
  size_t i;

  ASSERT_NOT_NULL(f.prog);

  for (i = 0; i < length(f); i++) {
    unsigned code = f.code->prog[i].code;

    if (code == (BPF_JMP | BPF_JSLT | BPF_X) ||
        code == (BPF_JMP | BPF_JSLT | BPF_K))
      signed_lt = true;
    if (code == (BPF_JMP | BPF_JLT | BPF_X) ||
        code == (BPF_JMP | BPF_JLT | BPF_K))
      unsigned_lt = true;
  }

  ASSERT_TRUE(signed_lt);
  ASSERT_FALSE(unsigned_lt);
  release(f);
}

TEST_SUITE(emit_tests) {
  TEST_CASE(emit_string_pointer_field);
  TEST_CASE(emit_map_constant_key);
  TEST_CASE(emit_map_string_key);
  TEST_CASE(emit_map_lookup_zeroes_missing_key);
  TEST_CASE(emit_kprobe_argument);
  TEST_CASE(emit_signed_ordering_jump);
  TEST_CASE(emit_begin_and_end);
  TEST_CASE(emit_begin_and_end_scopes);
  TEST_CASE(emit_string_inline_field);
  TEST_CASE(emit_simple_arithmetic);
  TEST_CASE(emit_immediate_load);
  TEST_CASE(emit_jump_offsets);
  TEST_CASE(emit_for_back_edge);
  TEST_CASE(emit_map_update_uses_pseudo_fd);
  TEST_CASE(emit_map_lookup_checks_null);
  TEST_CASE(emit_ring_output);
  TEST_CASE(emit_string_literal_zeroes_slot);
  TEST_CASE(emit_strcmp);
  TEST_CASE(emit_strcmp_literals);
  TEST_CASE(emit_buffer_grows);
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
