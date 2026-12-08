#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "test_framework.h"
#include "text.h"

void test_duplicate_and_compare(test_suite_t *suite);
void test_unescape(test_suite_t *suite);
void test_unescape_trailing_backslash(test_suite_t *suite);
void test_read_file(test_suite_t *suite);
void test_read_missing_file(test_suite_t *suite);
void test_read_pseudo_file_with_zero_size(test_suite_t *suite);
void test_open_format(test_suite_t *suite);

TEST_SUITE(text_tests) {
  TEST_CASE(duplicate_and_compare);
  TEST_CASE(unescape);
  TEST_CASE(unescape_trailing_backslash);
  TEST_CASE(read_file);
  TEST_CASE(read_missing_file);
  TEST_CASE(read_pseudo_file_with_zero_size);
  TEST_CASE(open_format);
}

void test_duplicate_and_compare(test_suite_t *suite) {
  char original[] = "bscript";
  char *copy = string_duplicate(original);

  ASSERT_STR_EQ(original, copy);
  ASSERT_TRUE(copy != original);
  ASSERT_TRUE(string_equal(copy, original));
  ASSERT_FALSE(string_equal(copy, "other"));
  ASSERT_TRUE(string_equal(NULL, NULL));
  ASSERT_FALSE(string_equal(copy, NULL));
  free(copy);
}

void test_unescape(test_suite_t *suite) {
  char *text = string_unescape("one\\ntwo\\tthree\\\\four\\q");

  ASSERT_STR_EQ("one\ntwo\tthree\\fourq", text);
  free(text);
}

void test_unescape_trailing_backslash(test_suite_t *suite) {
  char *text = string_unescape("value\\");

  ASSERT_STR_EQ("value\\", text);
  free(text);
}

void test_read_file(test_suite_t *suite) {
  const char *path = "build/tests/text-input.txt";
  FILE *file = fopen(path, "wb");
  char *content;

  ASSERT_NOT_NULL(file);
  ASSERT_EQ(7, fwrite("content", 1, 7, file));
  ASSERT_EQ(0, fclose(file));

  content = file_read_all(path);
  ASSERT_STR_EQ("content", content);
  free(content);
  remove(path);

  file = fopen(path, "wb");
  ASSERT_NOT_NULL(file);
  ASSERT_EQ(0, fclose(file));
  content = file_read_all(path);
  ASSERT_STR_EQ("", content);
  free(content);
  remove(path);
}

void test_read_missing_file(test_suite_t *suite) {
  ASSERT_NULL(file_read_all("build/tests/does-not-exist.txt"));
}

/*
 * A tracefs file reports st_size 0 while it has hundreds of bytes, so the
 * reader must not size the buffer from the file size. /proc/version is the
 * same kind of file and exists on every Linux host.
 */
void test_read_pseudo_file_with_zero_size(test_suite_t *suite) {
  char *content = file_read_all("/proc/version");

  ASSERT_NOT_NULL(content);
  ASSERT_TRUE(strlen(content) > 8);
  ASSERT_TRUE(strstr(content, "Linux") != NULL);
  free(content);
}

void test_open_format(test_suite_t *suite) {
  FILE *file = file_open_format("w", "build/tests/%s-%d.txt", "formatted", 1);

  ASSERT_NOT_NULL(file);
  ASSERT_EQ(0, fclose(file));
  ASSERT_EQ(0, remove("build/tests/formatted-1.txt"));
}

int main(void) {
  test_suite_t *suite = test_suite_create("Text Tests");
  g_current_suite = suite;

  test_suite_text_tests(suite);
  test_suite_print_results(suite);

  int exit_code = (suite->failed == 0) ? 0 : 1;
  test_suite_destroy(suite);
  return exit_code;
}
