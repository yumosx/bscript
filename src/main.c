#include "main.h"

#include <errno.h>
#include <linux/bpf.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "backend.h"
#include "bpf_sys.h"
#include "kernel.h"
#include "kernel_types.h"
#include "log.h"
#include "map_print.h"
#include "memory.h"
#include "ring_buffer.h"
#include "text.h"

static int dump_ir = 0;
static int load_programs = 0;
static int term_sig = 0;

static void term(int sig) {
  term_sig = sig;
}

/*
 * BEGIN and END have no kernel event, so they are executed by user space with
 * BPF_PROG_TEST_RUN: BEGIN before the trace probes are attached, END after
 * tracing stops.
 */
typedef enum probe_phase {
  PROBE_PHASE_BEGIN,
  PROBE_PHASE_TRACE,
  PROBE_PHASE_END,
} probe_phase;

static probe_phase phase_of(const node_t *item) {
  if (item->type != NODE_TEST)
    return PROBE_PHASE_TRACE;

  return strcmp(item->probe.name, "END") == 0 ? PROBE_PHASE_END
                                              : PROBE_PHASE_BEGIN;
}

/*
 * Registers every out() call with the ring buffer reader. The semantic context
 * already holds one record per call in id order, including the calls nested in
 * if() and unroll(), so walking it keeps the reader index equal to the id the
 * kernel writes into each record.
 */
static void register_ring_outputs(sema_ctx *ctx, ring_output *ring) {
  size_t i;

  for (i = 0; i < ctx->record_count; i++) {
    const sema_record *record = &ctx->records[i];
    /* The script stores \n as two characters; decode it for output. */
    char *format = string_unescape(record->call->call.args->name);

    ring_output_register(ring, record, format);
  }
}

/* Compiles one probe and prints its IR when --dump-ir asked for it. */
static ebpf_t *compile_probe(backend *b, const node_t *item, size_t index) {
  ebpf_t *code = ebpf_new();

  code->name = item->probe.name;
  backend_compile_probe(b, item, index, code);

  if (dump_ir) {
    ir_program *prog = ir_program_create(item);

    ir_lower_indexed(prog, b->ctx, index);
    ir_allocate(prog);
    ir_dump(prog, stdout);
    ir_program_destroy(prog);
  }

  return code;
}

/*
 * Loads a BEGIN/END program. The raw tracepoint type is the one the kernel lets
 * user space execute through BPF_PROG_TEST_RUN, and it needs no attach point.
 */
static int load_special(ebpf_t *code) {
  int fd = bpf_prog_load(BPF_PROG_TYPE_RAW_TRACEPOINT, code->prog,
                         (int)(code->ip - code->prog));

  if (fd < 0) {
    log_error("%s: cannot load program\n%s\n", code->name, bpf_log_buf);
    return -1;
  }

  return fd;
}

/* Runs one loaded BEGIN/END program once. */
static int run_special(int fd, const char *name) {
  int rc = bpf_prog_test_run(fd);

  if (rc != 0) {
    log_error("%s: cannot run program: %s\n", name, strerror(-rc));
    return -1;
  }

  return 0;
}

/* Attaches one trace probe, the only phase that has a kernel event. */
static int attach_trace_probe(const node_t *item, ebpf_t *code) {
  int id = 0, rc = 0;

  if (item->type == NODE_PROBE)
    id = bpf_get_probe_id(item->probe.name);
  else if (item->type == NODE_KPROBE)
    id = bpf_get_kprobe_id(item->probe.name);

  if (id < 0) {
    /* The event does not exist on this host; skip it and keep going. */
    log_error("%s: not found in tracefs, skipped\n", item->probe.name);
    return -1;
  }

  if (item->type == NODE_PROBE)
    rc = attach_probe(code, id);
  else if (item->type == NODE_KPROBE)
    rc = bpf_kprobe_attach(code, id);

  if (rc != 0) {
    log_error("failed to attach %s (id=%d)\n", item->probe.name, id);
    return -1;
  }

  return 0;
}

/*
 * Compiles every probe. With --load the programs are created, attached and
 * run; otherwise the pipeline stops after emission, which is the default so the
 * compiler stays usable on hosts without eBPF privileges.
 */
static int run(const char *filename, node_t *node) {
  sema_ctx *ctx = sema_ctx_create();
  backend b = {.ring_fd = -1};
  ring_output ring = {.mapfd = -1};
  node_t *item;
  size_t probe_index = 0;
  size_t trace_probes = 0;
  int *end_fds = NULL;
  size_t end_count = 0;
  int status = EXIT_SUCCESS;

  sema_set_kernel_types(ctx, kernel_types_system());
  sema_analyze(ctx, node);
  sema_diag_print(ctx, filename, stderr);

  if (ctx->error_count) {
    sema_ctx_destroy(ctx);
    return EXIT_FAILURE;
  }

  if (load_programs && ring_output_init(&ring, 256 * 4096) != 0) {
    sema_ctx_destroy(ctx);
    return EXIT_FAILURE;
  }

  backend_init(&b, ctx, -1);
  b.ring_fd = ring.mapfd;

  if (load_programs)
    register_ring_outputs(ctx, &ring);

  /* Maps exist before BEGIN runs: a script may fill and read them there. */
  if (load_programs && backend_create_maps(&b, ctx) != 0) {
    backend_destroy(&b);
    sema_ctx_destroy(ctx);
    return EXIT_FAILURE;
  }

  /*
   * BEGIN first, before any trace probe is attached. Every pass walks the
   * program in order and counts the same probes, so probe_index keeps matching
   * the scope semantic analysis created for each one.
   */
  probe_index = 0;
  LIST_FOR_EACH(item, node) {
    ebpf_t *code;
    size_t index;

    if (item->type == NODE_MAP_DECL)
      continue;

    index = probe_index++;

    if (!load_programs || phase_of(item) != PROBE_PHASE_BEGIN)
      continue;

    code = compile_probe(&b, item, index);
    {
      int fd = load_special(code);

      if (fd < 0 || run_special(fd, code->name) != 0)
        status = EXIT_FAILURE;
      if (fd >= 0)
        close(fd);
    }
    free(code);
  }

  /* Then the trace probes, and END is only loaded: it runs after tracing. */
  probe_index = 0;
  LIST_FOR_EACH(item, node) {
    probe_phase phase;
    ebpf_t *code;
    size_t index;

    if (item->type == NODE_MAP_DECL)
      continue;

    index = probe_index++;
    phase = phase_of(item);

    /* BEGIN already ran in the first pass. */
    if (load_programs && phase == PROBE_PHASE_BEGIN)
      continue;

    code = compile_probe(&b, item, index);

    if (load_programs && phase == PROBE_PHASE_TRACE) {
      if (attach_trace_probe(item, code) == 0)
        trace_probes++;
      else
        status = EXIT_FAILURE;
    } else if (load_programs && phase == PROBE_PHASE_END) {
      int fd = load_special(code);

      if (fd < 0) {
        status = EXIT_FAILURE;
      } else {
        end_fds = xreallocarray(end_fds, end_count + 1, sizeof(*end_fds));
        end_fds[end_count++] = fd;
      }
    }

    free(code);
  }

  if (load_programs) {
    if (trace_probes) {
      siginterrupt(SIGINT, 1);
      signal(SIGINT, term);
      ring_output_loop(&ring, &term_sig);
    } else {
      /* Nothing to trace: BEGIN has run, END runs right away. */
      log_info("%s: no probes to attach\n", filename);
    }

    /* END closes the script out, then its output is flushed before the maps. */
    {
      size_t i;

      for (i = 0; i < end_count; i++) {
        if (run_special(end_fds[i], "END") != 0)
          status = EXIT_FAILURE;
        close(end_fds[i]);
      }
    }

    /*
     * Flush what BEGIN/END wrote. A plain BEGIN-only script never enters the
     * poll loop, so without this its output would be dropped.
     */
    ring_output_drain(&ring, 100);

    /* Like bpftrace, the maps are printed when tracing stops. */
    map_print_all(stdout, b.maps, b.map_count);
    ring_output_destroy(&ring);
  } else if (!dump_ir) {
    log_info("%s: compiled %zu probe(s); use --load to run\n", filename,
             probe_index);
  }

  free(end_fds);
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
