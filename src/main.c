#include "main.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "log.h"
#include "text.h"

/*
 * Compiler backend placeholder.
 *
 * Semantic analysis, the IR and code generation were removed for a redesign.
 * Only the front end (lexer, parser, AST) and the eBPF instruction layer are
 * wired up today; the new pipeline gets connected here.
 */
static int run(node_t *node) {
  (void)node;
  log_error("code generation is unavailable: semantic analysis and IR are "
            "under redesign\n");
  return EXIT_FAILURE;
}

int main(int argc, char **argv) {
  char *filename, *input;
  lexer_t *lexer;
  parser_t *parser;
  node_t *node;
  int status;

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

  status = run(node);
  free_node_list(node);
  free(input);
  return status;
}
