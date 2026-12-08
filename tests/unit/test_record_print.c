#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "record_print.h"
#include "test_framework.h"

/* User-space record decoding tests with plain byte buffers. */

static void put_u64(void *buffer, size_t offset, uint64_t value) {
  memcpy((char *)buffer + offset, &value, sizeof(value));
}

static void put_str(void *buffer, size_t offset, size_t size,
                    const char *text) {
  memset((char *)buffer + offset, 0, size);
  memcpy((char *)buffer + offset, text, strlen(text));
}

static sema_record make_record(sema_record_field *fields, size_t count,
                               size_t size) {
  sema_record record = {0};

  record.fields = fields;
  record.count = count;
  record.size = size;
  return record;
}

static char *render(const sema_record *record, const char *format,
                    const void *data) {
  char *buffer = NULL;
  size_t size = 0;
  FILE *stream = open_memstream(&buffer, &size);

  record_print(stream, record, format, data, record->size);
  fclose(stream);
  return buffer;
}

void test_print_int(test_suite_t *suite) {
  char data[8];
  sema_record_field fields[] = {{.offset = 0, .size = 8, .conversion = 'd'}};
  sema_record record = make_record(fields, 1, 8);
  char *out;

  put_u64(data, 0, 4242);
  out = render(&record, "%d\n", data);

  ASSERT_STR_EQ("4242\n", out);
  free(out);
}

void test_print_negative_int(test_suite_t *suite) {
  char data[8];
  sema_record_field fields[] = {{.offset = 0, .size = 8, .conversion = 'd'}};
  sema_record record = make_record(fields, 1, 8);
  char *out;

  put_u64(data, 0, (uint64_t)-7);
  out = render(&record, "%d", data);

  ASSERT_STR_EQ("-7", out);
  free(out);
}

void test_print_string(test_suite_t *suite) {
  char data[16];
  sema_record_field fields[] = {{.offset = 0, .size = 16, .conversion = 's'}};
  sema_record record = make_record(fields, 1, 16);
  char *out;

  put_str(data, 0, 16, "bash");
  out = render(&record, "%s", data);

  ASSERT_STR_EQ("bash", out);
  free(out);
}

void test_print_mixed(test_suite_t *suite) {
  char data[32];
  sema_record_field fields[] = {
      {.offset = 0, .size = 8, .conversion = 'd'},
      {.offset = 8, .size = 16, .conversion = 's'},
      {.offset = 24, .size = 8, .conversion = 'd'},
  };
  sema_record record = make_record(fields, 3, 32);
  char *out;

  put_u64(data, 0, 1234);
  put_str(data, 8, 16, "sh");
  put_u64(data, 24, 99);

  out = render(&record, "pid=%d comm=%s cpu=%d\n", data);
  ASSERT_STR_EQ("pid=1234 comm=sh cpu=99\n", out);
  free(out);
}

void test_print_hex(test_suite_t *suite) {
  char data[8];
  sema_record_field fields[] = {{.offset = 0, .size = 8, .conversion = 'x'}};
  sema_record record = make_record(fields, 1, 8);
  char *out;

  put_u64(data, 0, 0xbeef);
  out = render(&record, "%x", data);

  ASSERT_STR_EQ("beef", out);
  free(out);
}

void test_print_percent_literal(test_suite_t *suite) {
  sema_record record = make_record(NULL, 0, 0);
  char *out = render(&record, "100%%\n", NULL);

  ASSERT_STR_EQ("100%\n", out);
  free(out);
}

void test_print_width_applies(test_suite_t *suite) {
  char data[8];
  sema_record_field fields[] = {{.offset = 0, .size = 8, .conversion = 'd'}};
  sema_record record = make_record(fields, 1, 8);
  char *out;

  /* Column alignment is the whole point of `%-18d` in an out() format. */
  put_u64(data, 0, 5);
  out = render(&record, "%-18d|", data);

  ASSERT_STR_EQ("5                 |", out);
  free(out);
}

void test_print_precision_applies(test_suite_t *suite) {
  char data[16];
  sema_record_field fields[] = {{.offset = 0, .size = 16, .conversion = 's'}};
  sema_record record = make_record(fields, 1, 16);
  char *out;

  put_str(data, 0, 16, "abcdefgh");
  out = render(&record, "%.3s", data);

  ASSERT_STR_EQ("abc", out);
  free(out);
}

void test_print_zero_padded_hex(test_suite_t *suite) {
  char data[8];
  sema_record_field fields[] = {{.offset = 0, .size = 8, .conversion = 'X'}};
  sema_record record = make_record(fields, 1, 8);
  char *out;

  put_u64(data, 0, 0x2a);
  out = render(&record, "%#08X", data);

  ASSERT_STR_EQ("0X00002A", out);
  free(out);
}

void test_print_octal(test_suite_t *suite) {
  char data[8];
  sema_record_field fields[] = {{.offset = 0, .size = 8, .conversion = 'o'}};
  sema_record record = make_record(fields, 1, 8);
  char *out;

  put_u64(data, 0, 8);
  out = render(&record, "%o", data);

  ASSERT_STR_EQ("10", out);
  free(out);
}

void test_print_string_is_bounded(test_suite_t *suite) {
  char data[8];
  sema_record_field fields[] = {{.offset = 0, .size = 8, .conversion = 's'}};
  sema_record record = make_record(fields, 1, 8);
  char *out;

  /* Not NUL terminated inside its slot: the size must still cap the read. */
  memset(data, 'x', sizeof(data));
  out = render(&record, "%s", data);

  ASSERT_STR_EQ("xxxxxxxx", out);
  free(out);
}

void test_print_char(test_suite_t *suite) {
  char data[8];
  sema_record_field fields[] = {{.offset = 0, .size = 8, .conversion = 'c'}};
  sema_record record = make_record(fields, 1, 8);
  char *out;

  put_u64(data, 0, 'A');
  out = render(&record, "%c", data);

  ASSERT_STR_EQ("A", out);
  free(out);
}

TEST_SUITE(record_print_tests) {
  TEST_CASE(print_int);
  TEST_CASE(print_negative_int);
  TEST_CASE(print_string);
  TEST_CASE(print_mixed);
  TEST_CASE(print_hex);
  TEST_CASE(print_percent_literal);
  TEST_CASE(print_width_applies);
  TEST_CASE(print_precision_applies);
  TEST_CASE(print_zero_padded_hex);
  TEST_CASE(print_octal);
  TEST_CASE(print_string_is_bounded);
  TEST_CASE(print_char);
}

int main(int argc, char *argv[]) {
  test_suite_t *suite = test_suite_create("Record Print Tests");
  g_current_suite = suite;

  test_suite_record_print_tests(suite);
  test_suite_print_results(suite);

  int exit_code = (suite->failed == 0) ? 0 : 1;
  test_suite_destroy(suite);
  return exit_code;
}
