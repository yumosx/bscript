#include "main.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kernel_types.h"
#include "log.h"
#include "sema.h"
#include "text.h"

/*
 * The pipeline stops after semantic analysis: the IR and code generation are
 * still being redesigned. Warnings are printed even on success, errors stop
 * the compilation before any eBPF program is built.
 */
static int run(const char *filename, node_t *node) {
  sema_ctx *ctx = sema_ctx_create();
  int status;

  sema_set_kernel_types(ctx, kernel_types_system());
  sema_analyze(ctx, node);
  sema_diag_print(ctx, filename, stderr);

  status = ctx->error_count ? EXIT_FAILURE : EXIT_SUCCESS;
  if (!ctx->error_count)
    log_error("%s: semantic analysis passed; code generation is not "
              "implemented yet\n",
              filename);

  sema_ctx_destroy(ctx);
  return status;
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

  status = run(filename, node);
  free_node_list(node);
  free(input);
  return status;
}
