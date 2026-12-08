#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "memory.h"
#include "test_framework.h"

test_suite_t *g_current_suite;

void test_zero_initialization(test_suite_t *suite);
void test_array_growth(test_suite_t *suite);
void test_array_rejects_invalid_requests(test_suite_t *suite);
void test_array_rejects_overflow(test_suite_t *suite);

TEST_SUITE(memory_tests) {
  TEST_CASE(zero_initialization);
  TEST_CASE(array_growth);
  TEST_CASE(array_rejects_invalid_requests);
  TEST_CASE(array_rejects_overflow);
}

void test_zero_initialization(test_suite_t *suite) {
  unsigned char *data = xcalloc(8, sizeof(*data));

  for (int i = 0; i < 8; i++)
    ASSERT_EQ(0, data[i]);
  free(data);
}

void test_array_growth(test_suite_t *suite) {
  int *data = NULL;
  size_t capacity = 0;
  int *slot;

  for (int i = 0; i < 40; i++) {
    slot = array_append((void **)&data, &capacity, sizeof(*data), i, 100, 1);
    ASSERT_NOT_NULL(slot);
    *slot = i;
  }

  ASSERT_TRUE(capacity >= 40);
  ASSERT_TRUE(capacity <= 100);
  for (int i = 0; i < 40; i++)
    ASSERT_EQ(i, data[i]);

  slot = array_append((void **)&data, &capacity, sizeof(*data), 40, 40, 1);
  ASSERT_NULL(slot);
  ASSERT_EQ(39, data[39]);
  free(data);
}

void test_array_rejects_invalid_requests(test_suite_t *suite) {
  int *data = xcalloc(1, sizeof(*data));
  size_t capacity = 1;

  ASSERT_NULL(array_append(NULL, &capacity, sizeof(*data), 0, 10, 1));
  ASSERT_NULL(array_append((void **)&data, NULL, sizeof(*data), 0, 10, 1));
  ASSERT_NULL(array_append((void **)&data, &capacity, 0, 0, 10, 1));
  ASSERT_NULL(array_append((void **)&data, &capacity, sizeof(*data), 2, 10, 1));
  ASSERT_NULL(array_append((void **)&data, &capacity, sizeof(*data), 0, 0, 1));
  free(data);
}

void test_array_rejects_overflow(test_suite_t *suite) {
  void *data = NULL;
  size_t capacity = 0;

  ASSERT_NULL(array_append(&data, &capacity, 2, SIZE_MAX / 2 + 1, SIZE_MAX, 0));
  ASSERT_NULL(array_append(&data, &capacity, 2, 0, SIZE_MAX, SIZE_MAX));
}

int main(void) {
  test_suite_t *suite = test_suite_create("Memory Tests");
  g_current_suite = suite;

  test_suite_memory_tests(suite);
  test_suite_print_results(suite);

  int exit_code = (suite->failed == 0) ? 0 : 1;
  test_suite_destroy(suite);
  return exit_code;
}
