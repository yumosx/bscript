#include "main.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "log.h"
#include "memory.h"
#include "text.h"
#include "vector.h"

static int term_sig = 0;
static void term(int sig) {
  term_sig = sig;
  return;
}

void attach(node_t *node, ebpf_t *ctx, int id) {
  switch (node->type) {
  case NODE_TEST:
    bpf_test_attach(ctx);
    break;
  case NODE_KPROBE:
    bpf_kprobe_attach(ctx, id);
    break;
  case NODE_PROBE:
    bpf_probe_attach(ctx, id);
    break;
  default:
    break;
  }
}

void print_map(symtable_t *st) {
  int i;
  for (i = 0; i < st->len; i++) {
    if (st->table[i].type == SYM_MAP) {
      map_dump(st->table[i].map->map);
    }
  }
}

void run(node_t *node) {
  node_t *head;
  ebpf_t *code;
  prog_t *prog;
  symtable_t *st = symtable_new();
  evpipe_t *evp = xcalloc(1, sizeof(*evp));
  evpipe_init(evp, 4 << 10);

  LIST_FOR_EACH(head, node) {
    code = ebpf_new();
    code->evp = evp;
    code->st = st;

    sema(head, code);
    prog = gen_prog(head);
    prog->ctx = code;
    compile(prog);

    attach(head, prog->ctx, head->probe.traceid);
  }

  siginterrupt(SIGINT, 1);
  signal(SIGINT, term);
  evpipe_loop(evp, &term_sig, -1);
  print_map(st);
}

int main(int argc, char **argv) {
  char *filename, *input;
  lexer_t *lexer;
  parser_t *parser;
  node_t *node;

  if (argc != 2)
    fatal("usage: %s <script.bs>\n", argv[0]);

  filename = argv[1];
  input = file_read_all(filename);
  if (!input)
    return EXIT_FAILURE;

  lexer = lexer_init(input);
  parser = parser_init(lexer);
  node = parse_program(parser);

  if (!node) {
    log_error("%s: %s\n", filename, parser_error(parser));
    parser_destroy(parser);
    free(input);
    return EXIT_FAILURE;
  }

  parser_destroy(parser);

  run(node);
  free_node_list(node);
  free(input);
  return EXIT_SUCCESS;
}