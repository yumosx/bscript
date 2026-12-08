#ifndef BSCRIPT_BACKEND_H
#define BSCRIPT_BACKEND_H

#include "ir.h"
#include "sema.h"

/*
 * Runtime construction: creates the kernel maps referenced by the program,
 * emits every probe and loads it, then attaches to the tracepoint or kprobe.
 *
 * Kept separate from emission so tests can exercise compilation without
 * touching the kernel. Every entry point takes explicit descriptors instead of
 * global state.
 */

typedef struct backend {
  sema_ctx *ctx;
  ir_map **maps; /* one per sema_map, declaration order */
  size_t map_count;
  int perf_fd; /* perf event array used by out() */
  int ring_fd; /* ring buffer used by out(), -1 disables it */
} backend;

/* Records the semantic context and the perf map fd; creates nothing. */
void backend_init(backend *b, sema_ctx *ctx, int perf_fd);

/* Creates all declared maps. Returns 0 on success, -1 on failure. */
int backend_create_maps(backend *b, sema_ctx *ctx);

/* Compiles one probe into `code` without loading it. */
void backend_compile_probe(backend *b, const node_t *probe, size_t probe_index,
                           ebpf_t *code);

void backend_destroy(backend *b);

#endif
