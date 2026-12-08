#include <stdlib.h>

#include "test_framework.h"
#include "vector.h"

test_suite_t *g_current_suite;

void test_push_and_growth(test_suite_t *suite);
void test_unique_elements(test_suite_t *suite);
void test_destroy_empty_vector(test_suite_t *suite);

TEST_SUITE(vector_tests) {
  TEST_CASE(push_and_growth);
  TEST_CASE(unique_elements);
  TEST_CASE(destroy_empty_vector);
}

void test_push_and_growth(test_suite_t *suite) {
  vec_t *vector = vector_create();

  ASSERT_EQ(0, vector->len);
  for (size_t i = 0; i < 100; i++)
    vector_push(vector, (void *)(i + 1));

  ASSERT_EQ(100, vector->len);
  ASSERT_TRUE(vector->cap >= vector->len);
  for (size_t i = 0; i < vector->len; i++)
    ASSERT_EQ(i + 1, (size_t)vector->data[i]);
  vector_destroy(vector);
}

void test_unique_elements(test_suite_t *suite) {
  vec_t *vector = vector_create();
  int first = 1, second = 2;

  ASSERT_TRUE(vector_add_unique(vector, &first));
  ASSERT_FALSE(vector_add_unique(vector, &first));
  ASSERT_TRUE(vector_contains(vector, &first));
  ASSERT_FALSE(vector_contains(vector, &second));
  ASSERT_TRUE(vector_add_unique(vector, &second));
  ASSERT_EQ(2, vector->len);
  vector_destroy(vector);
}

void test_destroy_empty_vector(test_suite_t *suite) {
  vec_t *vector = vector_create();

  ASSERT_EQ(0, vector->len);
  vector_destroy(vector);
  vector_destroy(NULL);
}

int main(void) {
  test_suite_t *suite = test_suite_create("Vector Tests");
  g_current_suite = suite;

  test_suite_vector_tests(suite);
  test_suite_print_results(suite);

  int exit_code = (suite->failed == 0) ? 0 : 1;
  test_suite_destroy(suite);
  return exit_code;
}
