#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "map_print.h"
#include "test_framework.h"

/*
 * Histogram rendering tests. The bucket arithmetic runs in the kernel, so what
 * is checked here is the user-space half: the labels and the bars that make the
 * counts readable.
 */

static char *render(const uint64_t *counts, size_t buckets) {
  char *buffer = NULL;
  size_t size = 0;
  FILE *stream = open_memstream(&buffer, &size);

  map_print_histogram(stream, "hist", counts, buckets);
  fclose(stream);
  return buffer;
}

static void label(size_t bucket, char *buffer, size_t capacity) {
  map_print_histogram_label(bucket, buffer, capacity);
}

/* Per-CPU values are one slot per CPU; the printer sums them. */
void test_reduce_sums_cpu_slots(test_suite_t *suite) {
  uint64_t slots[3] = {2, 3, 5};

  ASSERT_EQ(10, map_print_reduce_sum(slots, sizeof(uint64_t), 3));
}

void test_reduce_single_slot(test_suite_t *suite) {
  uint64_t slots[1] = {42};

  ASSERT_EQ(42, map_print_reduce_sum(slots, sizeof(uint64_t), 1));
}

/* The kernel rounds every per-CPU slot up to 8 bytes, so a 4-byte value
 * still advances 8 bytes per CPU. */
void test_reduce_respects_slot_stride(test_suite_t *suite) {
  /* Two 4-byte values, each padded to the next 8-byte boundary. */
  const unsigned char slots[16] = {7, 0, 0, 0, 0, 0, 0, 0,
                                   5, 0, 0, 0, 0, 0, 0, 0};

  ASSERT_EQ(8, map_print_slot_stride(4));
  ASSERT_EQ(8, map_print_slot_stride(8));
  ASSERT_EQ(16, map_print_slot_stride(9));
  ASSERT_EQ(12, map_print_reduce_sum(slots, 4, 2));
}

void test_cpu_slots_of_a_normal_map(test_suite_t *suite) {
  sema_map decl = {0};
  ir_map map = {.decl = &decl, .value_size = 8, .percpu = false};

  ASSERT_EQ(1, map_print_cpu_slots(&map));

  map.percpu = true;
  /* A per-CPU map has at least one slot, and one per possible CPU. */
  ASSERT_TRUE(map_print_cpu_slots(&map) >= 1);
}

void test_histogram_labels(test_suite_t *suite) {
  char buffer[32];

  label(0, buffer, sizeof(buffer));
  ASSERT_STR_EQ("< 0", buffer);

  /* Bucket i covers [2^(i-1), 2^i); bucket 1 covers the first two values. */
  label(1, buffer, sizeof(buffer));
  ASSERT_STR_EQ("[0, 2)", buffer);

  label(2, buffer, sizeof(buffer));
  ASSERT_STR_EQ("[2, 4)", buffer);

  label(4, buffer, sizeof(buffer));
  ASSERT_STR_EQ("[8, 16)", buffer);

  /* Large bounds use binary suffixes, like bpftrace prints them. */
  label(11, buffer, sizeof(buffer));
  ASSERT_STR_EQ("[1k, 2k)", buffer);

  label(21, buffer, sizeof(buffer));
  ASSERT_STR_EQ("[1M, 2M)", buffer);

  label(31, buffer, sizeof(buffer));
  ASSERT_STR_EQ("[1G, 2G)", buffer);
}

void test_histogram_empty_prints_nothing(test_suite_t *suite) {
  uint64_t counts[6] = {0};
  char *out = render(counts, 6);

  ASSERT_STR_EQ("", out);
  free(out);
}

void test_histogram_renders_buckets(test_suite_t *suite) {
  uint64_t counts[6] = {0};
  char *out;

  counts[3] = 4; /* one value in [4, 8) */

  out = render(counts, 6);

  /* Empty buckets up to the last filled one are printed so the shape shows. */
  ASSERT_TRUE(strstr(out, "hist:\n") == out);
  ASSERT_TRUE(strstr(out, "< 0") != NULL);
  ASSERT_TRUE(strstr(out, "[0, 2)") != NULL);
  ASSERT_TRUE(strstr(out, "[4, 8)") != NULL);
  /* The only filled bucket draws a bar of the full width. */
  ASSERT_TRUE(strstr(out, "4 |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|") != NULL);
  free(out);
}

void test_histogram_bars_scale(test_suite_t *suite) {
  uint64_t counts[4] = {0};
  char *out;
  char *line;

  counts[2] = 10;
  counts[3] = 5;

  out = render(counts, 4);

  /* The fullest bucket fills the bar; a half count fills half of it. */
  line = strstr(out, "[2, 4)");
  ASSERT_NOT_NULL(line);
  ASSERT_TRUE(strstr(line, "10 |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|") != NULL);

  line = strstr(out, "[4, 8)");
  ASSERT_NOT_NULL(line);
  ASSERT_TRUE(strstr(line, "5 |@@@@@@@@@@@@@@@@ ") != NULL);
  free(out);
}

void test_histogram_negative_bucket(test_suite_t *suite) {
  uint64_t counts[3] = {0};
  char *out;

  counts[0] = 2; /* every negative value lands in bucket 0 */

  out = render(counts, 3);
  ASSERT_TRUE(strstr(out, "< 0") != NULL);
  ASSERT_TRUE(strstr(out, "2 |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|") != NULL);
  free(out);
}

TEST_SUITE(map_print_tests) {
  TEST_CASE(reduce_sums_cpu_slots);
  TEST_CASE(reduce_single_slot);
  TEST_CASE(reduce_respects_slot_stride);
  TEST_CASE(cpu_slots_of_a_normal_map);
  TEST_CASE(histogram_labels);
  TEST_CASE(histogram_empty_prints_nothing);
  TEST_CASE(histogram_renders_buckets);
  TEST_CASE(histogram_bars_scale);
  TEST_CASE(histogram_negative_bucket);
}

int main(int argc, char *argv[]) {
  test_suite_t *suite = test_suite_create("Map Print Tests");
  g_current_suite = suite;

  test_suite_map_print_tests(suite);
  test_suite_print_results(suite);

  int exit_code = (suite->failed == 0) ? 0 : 1;
  test_suite_destroy(suite);
  return exit_code;
}
