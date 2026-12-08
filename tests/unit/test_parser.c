#include <stdlib.h>

#include "lexer.h"
#include "parser.h"
#include "test_framework.h"

static node_t *parse(char *source) {
  lexer_t *lexer = lexer_init(source);
  parser_t *parser = parser_init(lexer);

  return parse_program(parser);
}

static void free_script(node_t *node) {
  node_t *next;

  while (node) {
    next = node->next;
    free_node(node);
    free(node);
    node = next;
  }
}

void test_syscall_probe(test_suite_t *suite);
void test_tracepoint_category(test_suite_t *suite);
void test_kprobe(test_suite_t *suite);
void test_mixed_probes_and_begin(test_suite_t *suite);
void test_empty_probe(test_suite_t *suite);

TEST_SUITE(parser_tests) {
  TEST_CASE(syscall_probe);
  TEST_CASE(tracepoint_category);
  TEST_CASE(kprobe);
  TEST_CASE(mixed_probes_and_begin);
  TEST_CASE(empty_probe);
}

void test_syscall_probe(test_suite_t *suite) {
  node_t *node =
      parse("probe syscall:sys_enter_execve { out(\"%s\\n\", comm()); }");

  ASSERT_NOT_NULL(node);
  ASSERT_EQ(NODE_PROBE, node->type);
  ASSERT_STR_EQ("syscalls/sys_enter_execve", node->probe.name);
  ASSERT_NOT_NULL(node->probe.stmts);
  ASSERT_EQ(NODE_CALL, node->probe.stmts->type);
  ASSERT_STR_EQ("out", node->probe.stmts->name);
  ASSERT_NULL(node->next);
  free_script(node);
}

void test_tracepoint_category(test_suite_t *suite) {
  node_t *node = parse("probe net:net_dev_start_xmit { }");

  ASSERT_NOT_NULL(node);
  ASSERT_EQ(NODE_PROBE, node->type);
  ASSERT_STR_EQ("net/net_dev_start_xmit", node->probe.name);
  free_script(node);
}

void test_kprobe(test_suite_t *suite) {
  node_t *node = parse("kprobe dev_queue_xmit { }");

  ASSERT_NOT_NULL(node);
  ASSERT_EQ(NODE_KPROBE, node->type);
  ASSERT_STR_EQ("dev_queue_xmit", node->probe.name);
  free_script(node);
}

void test_mixed_probes_and_begin(test_suite_t *suite) {
  node_t *head = parse("BEGIN { }"
                       "probe syscall:sys_enter_execve { }"
                       "kprobe dev_queue_xmit { }"
                       "probe exceptions:page_fault_user { }");
  node_t *node = head;

  ASSERT_EQ(NODE_TEST, node->type);
  ASSERT_STR_EQ("BEGIN", node->probe.name);

  node = node->next;
  ASSERT_EQ(NODE_PROBE, node->type);
  ASSERT_STR_EQ("syscalls/sys_enter_execve", node->probe.name);

  node = node->next;
  ASSERT_EQ(NODE_KPROBE, node->type);
  ASSERT_STR_EQ("dev_queue_xmit", node->probe.name);

  node = node->next;
  ASSERT_EQ(NODE_PROBE, node->type);
  ASSERT_STR_EQ("exceptions/page_fault_user", node->probe.name);
  ASSERT_NULL(node->next);

  free_script(head);
}

void test_empty_probe(test_suite_t *suite) {
  node_t *node = parse("probe syscall:sys_enter_execve { }");

  ASSERT_NULL(node->probe.stmts);
  free_script(node);
}

int main(void) {
  test_suite_t *suite = test_suite_create("Parser Tests");
  g_current_suite = suite;

  test_suite_parser_tests(suite);
  test_suite_print_results(suite);

  int exit_code = (suite->failed == 0) ? 0 : 1;
  test_suite_destroy(suite);
  return exit_code;
}
