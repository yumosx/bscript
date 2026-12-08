#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kernel_types.h"
#include "parser.h"
#include "sema.h"
#include "test_framework.h"

/*
 * Kernel field typing tests. The tracefs format parser is fed literal text and
 * the semantic analyzer gets a table-driven provider, so no running kernel is
 * involved.
 */

static const char *open_format =
    "name: sys_enter_open\n"
    "ID: 606\n"
    "format:\n"
    "\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;\n"
    "\tfield:unsigned char common_flags;\toffset:2;\tsize:1;\tsigned:0;\n"
    "\tfield:int __syscall_nr;\toffset:8;\tsize:4;\tsigned:1;\n"
    "\tfield:const char * filename;\toffset:16;\tsize:8;\tsigned:1;\n"
    "\tfield:int flags;\toffset:24;\tsize:4;\tsigned:1;\n"
    "\tfield:umode_t mode;\toffset:28;\tsize:2;\tsigned:0;\n"
    "\tfield:char comm[16];\toffset:32;\tsize:16;\tsigned:1;\n";

static const char *mmap_format =
    "\tfield:unsigned long len;\toffset:24;\tsize:8;\tsigned:0;\n"
    "\tfield:int fd;\toffset:40;\tsize:4;\tsigned:1;\n";

void test_format_int_field(test_suite_t *suite) {
  kernel_field field = {0};

  ASSERT_EQ(0, kernel_types_parse_format(open_format, "flags", &field));
  ASSERT_EQ(KERNEL_FIELD_INT, field.kind);
  ASSERT_EQ(24, field.offset);
  ASSERT_EQ(4, field.size);
  ASSERT_TRUE(field.is_signed);
  free(field.c_type);
}

void test_format_string_pointer(test_suite_t *suite) {
  kernel_field field = {0};

  ASSERT_EQ(0, kernel_types_parse_format(open_format, "filename", &field));
  ASSERT_EQ(KERNEL_FIELD_STR, field.kind);
  ASSERT_EQ(16, field.offset);
  /*
   * The pointer width is not the readable extent: a `const char *` field is
   * read into a string buffer, so `size` is that buffer.
   */
  ASSERT_EQ(KERNEL_STRING_MAX, field.size);
  ASSERT_EQ(KERNEL_STRING_POINTER, field.string_storage);
  free(field.c_type);
}

void test_format_string_array_keeps_length(test_suite_t *suite) {
  kernel_field field = {0};

  ASSERT_EQ(0, kernel_types_parse_format(open_format, "comm", &field));
  ASSERT_EQ(KERNEL_FIELD_STR, field.kind);
  ASSERT_EQ(16, field.size); /* char comm[16] */
  ASSERT_EQ(KERNEL_STRING_INLINE, field.string_storage);
  free(field.c_type);
}

void test_format_unsigned_long(test_suite_t *suite) {
  kernel_field field = {0};

  ASSERT_EQ(0, kernel_types_parse_format(mmap_format, "len", &field));
  ASSERT_EQ(KERNEL_FIELD_INT, field.kind);
  ASSERT_EQ(8, field.size);
  ASSERT_FALSE(field.is_signed);
  free(field.c_type);
}

void test_format_missing_field(test_suite_t *suite) {
  kernel_field field = {0};

  ASSERT_EQ(-2, kernel_types_parse_format(open_format, "nope", &field));
  ASSERT_NULL(field.c_type);
}

void test_format_common_fields(test_suite_t *suite) {
  kernel_field field = {0};

  ASSERT_EQ(0, kernel_types_parse_format(open_format, "common_type", &field));
  ASSERT_EQ(KERNEL_FIELD_INT, field.kind);
  ASSERT_EQ(0, field.offset);
  ASSERT_EQ(2, field.size);
  free(field.c_type);
}

void test_format_unsupported_struct(test_suite_t *suite) {
  const char *text =
      "\tfield:struct foo bar;\toffset:16;\tsize:8;\tsigned:0;\n";
  kernel_field field = {0};

  ASSERT_EQ(0, kernel_types_parse_format(text, "bar", &field));
  ASSERT_EQ(KERNEL_FIELD_UNSUPPORTED, field.kind);
  free(field.c_type);
}

void test_format_char_array(test_suite_t *suite) {
  const char *text =
      "\tfield:char comm[16];\toffset:16;\tsize:16;\tsigned:0;\n";
  kernel_field field = {0};

  ASSERT_EQ(0, kernel_types_parse_format(text, "comm", &field));
  ASSERT_EQ(KERNEL_FIELD_STR, field.kind);
  ASSERT_EQ(16, field.size);
  ASSERT_EQ(KERNEL_STRING_INLINE, field.string_storage);
  free(field.c_type);
}

/* A table-driven provider used instead of tracefs/BTF. */

typedef struct fake_entry {
  const char *container;
  const char *field;
  kernel_field_kind kind;
  size_t offset;
  size_t size;
} fake_entry;

static const fake_entry fake_fields[] = {
    {"syscalls/sys_enter_open", "filename", KERNEL_FIELD_STR, 16, 8},
    {"syscalls/sys_enter_open", "flags", KERNEL_FIELD_INT, 24, 4},
    {"syscalls/sys_exit_open", "ret", KERNEL_FIELD_INT, 16, 8},
    {"syscalls/sys_enter_mmap", "len", KERNEL_FIELD_INT, 24, 8},
    {"sk_buff", "len", KERNEL_FIELD_INT, 88, 4},
    {"sk_buff", "name", KERNEL_FIELD_UNSUPPORTED, 0, 8},
};

static int fake_lookup(const char *container, const char *field,
                       kernel_field *out) {
  size_t i;

  for (i = 0; i < sizeof(fake_fields) / sizeof(fake_fields[0]); i++) {
    if (strcmp(fake_fields[i].container, container) == 0 &&
        strcmp(fake_fields[i].field, field) == 0) {
      out->kind = fake_fields[i].kind;
      out->offset = fake_fields[i].offset;
      out->size = fake_fields[i].size;
      out->string_storage = fake_fields[i].kind == KERNEL_FIELD_STR
                                ? KERNEL_STRING_POINTER
                                : KERNEL_STRING_NONE;
      out->c_type = NULL;
      return 0;
    }
  }

  return -2;
}

static int fake_tracepoint(void *priv, const char *event, const char *field,
                           kernel_field *out) {
  (void)priv;
  return fake_lookup(event, field, out);
}

static int fake_struct(void *priv, const char *name, const char *field,
                       kernel_field *out) {
  (void)priv;
  return fake_lookup(name, field, out);
}

static const kernel_types fake_types = {
    .tracepoint_field = fake_tracepoint,
    .struct_field = fake_struct,
};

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
  sema_set_kernel_types(r.ctx, &fake_types);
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

static sema_type first_value_type(result r) {
  return sema_type_of(r.ctx, r.program->probe.stmts->dec.expr);
}

void test_args_string_field(test_suite_t *suite) {
  result r = analyze("probe syscalls:sys_enter_open {"
                     " name := args->filename;"
                     " out(\"%s\", name);"
                     "}");

  ASSERT_EQ(0, r.ctx->error_count);
  ASSERT_EQ(SEMA_TYPE_STR, first_value_type(r).kind);
  ASSERT_EQ(16, first_value_type(r).offset);
  release(r);
}

void test_args_int_field(test_suite_t *suite) {
  result r = analyze("probe syscalls:sys_enter_mmap {"
                     " len := args->len;"
                     " out(\"%d\", len + 1);"
                     "}");

  ASSERT_EQ(0, r.ctx->error_count);
  ASSERT_EQ(SEMA_TYPE_INT, first_value_type(r).kind);
  ASSERT_EQ(24, first_value_type(r).offset);
  release(r);
}

void test_args_missing_field(test_suite_t *suite) {
  result r = analyze("probe syscalls:sys_enter_open { a := args->nope; }");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "no field named 'nope'") != NULL);
  release(r);
}

void test_args_field_flows_into_format_check(test_suite_t *suite) {
  result r = analyze("probe syscalls:sys_exit_open {"
                     " out(\"%s\", args->ret);"
                     "}");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "expects a str, got int") != NULL);
  release(r);
}

void test_struct_field(test_suite_t *suite) {
  result r = analyze("kprobe dev_queue_xmit {"
                     " sk := (sk_buff*) arg0;"
                     " out(\"%d\", sk->len);"
                     "}");

  ASSERT_EQ(0, r.ctx->error_count);
  release(r);
}

void test_struct_field_type_mismatch(test_suite_t *suite) {
  result r = analyze("kprobe dev_queue_xmit {"
                     " sk := (sk_buff*) arg0;"
                     " out(\"%s\", sk->len);"
                     "}");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "expects a str, got int") != NULL);
  release(r);
}

void test_struct_field_unsupported(test_suite_t *suite) {
  result r = analyze("kprobe dev_queue_xmit {"
                     " sk := (sk_buff*) arg0;"
                     " a := sk->name;"
                     "}");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_EQ(SEMA_DIAG_UNSUPPORTED, r.ctx->diags[0].category);
  release(r);
}

void test_struct_field_on_scalar(test_suite_t *suite) {
  result r = analyze("kprobe dev_queue_xmit {"
                     " a := 1;"
                     " b := a->len;"
                     "}");

  ASSERT_EQ(1, r.ctx->error_count);
  ASSERT_TRUE(strstr(first_message(r), "needs args or a pointer") != NULL);
  release(r);
}

TEST_SUITE(kernel_types_tests) {
  TEST_CASE(format_int_field);
  TEST_CASE(format_string_pointer);
  TEST_CASE(format_string_array_keeps_length);
  TEST_CASE(format_unsigned_long);
  TEST_CASE(format_missing_field);
  TEST_CASE(format_common_fields);
  TEST_CASE(format_unsupported_struct);
  TEST_CASE(format_char_array);

  TEST_CASE(args_string_field);
  TEST_CASE(args_int_field);
  TEST_CASE(args_missing_field);
  TEST_CASE(args_field_flows_into_format_check);
  TEST_CASE(struct_field);
  TEST_CASE(struct_field_type_mismatch);
  TEST_CASE(struct_field_unsupported);
  TEST_CASE(struct_field_on_scalar);
}

int main(int argc, char *argv[]) {
  test_suite_t *suite = test_suite_create("Kernel Types Tests");
  g_current_suite = suite;

  test_suite_kernel_types_tests(suite);
  test_suite_print_results(suite);

  int exit_code = (suite->failed == 0) ? 0 : 1;
  test_suite_destroy(suite);
  return exit_code;
}
