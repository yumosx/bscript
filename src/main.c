#include "main.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "backend.h"
#include "kernel.h"
#include "kernel_types.h"
#include "log.h"
#include "memory.h"
#include "record_print.h"
#include "ring_buffer.h"
#include "text.h"

static int dump_ir = 0;
static int load_programs = 0;
static int use_ring_buffer = 0;
static int term_sig = 0;

static void term(int sig) {
  term_sig = sig;
}

/*
 * One handler per out() call: the record tells us the byte layout and the call
 * supplies the format string. Registration order matches the kernel-side event
 * type ids assigned by evhandler_register().
 */
typedef struct output_handler {
  evhandler_t handler;
  const sema_record *record;
  const char *format;
} output_handler;

static int output_event(event_t *ev, void *priv) {
  output_handler *out = priv;

  record_print(stdout, out->record, out->format, ev->data, ev->size);
  return 0;
}

static void register_outputs(sema_ctx *ctx, const node_t *program) {
  const node_t *item;

  LIST_FOR_EACH(item, program) {
    const node_t *stmt;

    if (item->type == NODE_MAP_DECL)
      continue;

    LIST_FOR_EACH(stmt, item->probe.stmts) {
      const sema_record *record;
      output_handler *out;

      if (stmt->type != NODE_CALL)
        continue;
      if (strcmp(stmt->name, "out") != 0 && strcmp(stmt->name, "printf") != 0)
        continue;

      record = sema_find_record(ctx, stmt);
      if (!record)
        continue;

      out = xcalloc(1, sizeof(*out));
      out->record = record;
      out->format = string_unescape(stmt->call.args->name);
      out->handler.priv = out;
      out->handler.handle = output_event;
      evhandler_register(&out->handler);
    }
  }
}

/* Registers every out() call with the ring buffer reader instead. */
static void register_ring_outputs(sema_ctx *ctx, const node_t *program,
                                  ring_output *ring) {
  const node_t *item;

  LIST_FOR_EACH(item, program) {
    const node_t *stmt;

    if (item->type == NODE_MAP_DECL)
      continue;

    LIST_FOR_EACH(stmt, item->probe.stmts) {
      const sema_record *record;

      if (stmt->type != NODE_CALL)
        continue;
      if (strcmp(stmt->name, "out") != 0 && strcmp(stmt->name, "printf") != 0)
        continue;

      record = sema_find_record(ctx, stmt);
      if (record) {
        /* The script stores \n as two characters; the decoder needs a real
         * newline in the format string. */
        char *format = string_unescape(stmt->call.args->name);
        ring_output_register(ring, record, format);
      }
    }
  }
}

/*
 * Compiles every probe. With --load the programs are created and attached;
 * otherwise the pipeline stops after emission, which is the default so the
 * compiler stays usable on hosts without eBPF privileges.
 */
static int run(const char *filename, node_t *node) {
  sema_ctx *ctx = sema_ctx_create();
  backend b = {.perf_fd = -1};
  node_t *item;
  size_t probe_index = 0;
  int status = EXIT_SUCCESS;

  sema_set_kernel_types(ctx, kernel_types_system());
  sema_analyze(ctx, node);
  sema_diag_print(ctx, filename, stderr);

  if (ctx->error_count) {
    sema_ctx_destroy(ctx);
    return EXIT_FAILURE;
  }

  /*
   * The perf event array must exist before emission because its fd is baked
   * into the bpf_perf_event_output call.
   */
  evpipe_t *evp = NULL;
  ring_output ring = {.mapfd = -1};

  if (load_programs && !use_ring_buffer) {
    evp = xcalloc(1, sizeof(*evp));
    evpipe_init(evp, 4 << 10);
  }

  if (load_programs && use_ring_buffer) {
    if (ring_output_init(&ring, 256 * 4096) != 0) {
      sema_ctx_destroy(ctx);
      return EXIT_FAILURE;
    }
  }

  backend_init(&b, ctx, evp ? evp->mapfd : -1);
  b.ring_fd = use_ring_buffer ? ring.mapfd : -1;

  if (use_ring_buffer)
    register_ring_outputs(ctx, node, &ring);
  else
    register_outputs(ctx, node);

  if (load_programs && backend_create_maps(&b, ctx) != 0) {
    backend_destroy(&b);
    sema_ctx_destroy(ctx);
    return EXIT_FAILURE;
  }

  LIST_FOR_EACH(item, node) {
    ebpf_t *code;

    if (item->type == NODE_MAP_DECL)
      continue;

    code = ebpf_new();
    code->name = item->probe.name;
    backend_compile_probe(&b, item, probe_index, code);

    if (dump_ir) {
      ir_program *prog = ir_program_create(item);

      ir_lower_indexed(prog, ctx, probe_index);
      ir_allocate(prog);
      ir_dump(prog, stdout);
      ir_program_destroy(prog);
    }

    if (load_programs) {
      int id = 0, rc = 0;

      if (item->type == NODE_PROBE)
        id = bpf_get_probe_id(item->probe.name);
      else if (item->type == NODE_KPROBE)
        id = bpf_get_kprobe_id(item->probe.name);

      if (item->type == NODE_PROBE)
        rc = attach_probe(code, id);
      else if (item->type == NODE_KPROBE)
        rc = bpf_kprobe_attach(code, id);
      else
        rc = bpf_test_attach(code);

      if (rc != 0) {
        log_error("failed to attach %s (id=%d)\n", item->probe.name, id);
        status = EXIT_FAILURE;
      }
    }

    free(code);
    probe_index++;
  }

  if (load_programs) {
    siginterrupt(SIGINT, 1);
    signal(SIGINT, term);

    if (use_ring_buffer)
      ring_output_loop(&ring, &term_sig);
    else
      evpipe_loop(evp, &term_sig, -1);

    free(evp);
    ring_output_destroy(&ring);
  } else if (!dump_ir) {
    log_info("%s: compiled %zu probe(s); use --load to run\n", filename,
             probe_index);
  }

  backend_destroy(&b);
  sema_ctx_destroy(ctx);
  return status;
}

int main(int argc, char **argv) {
  char *filename = NULL, *input;
  lexer_t *lexer;
  parser_t *parser;
  node_t *node;
  int status;
  int i;

  for (i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--dump-ir") == 0) {
      dump_ir = 1;
    } else if (strcmp(argv[i], "--load") == 0) {
      load_programs = 1;
    } else if (strcmp(argv[i], "--ringbuf") == 0) {
      use_ring_buffer = 1;
    } else if (argv[i][0] == '-') {
      fatal("unknown option: %s\n", argv[i]);
    } else {
      filename = argv[i];
    }
  }

  if (!filename)
    fatal("usage: %s [--dump-ir] [--load] <script.bs>\n", argv[0]);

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
