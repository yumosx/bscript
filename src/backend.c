#include "backend.h"

#include <linux/bpf.h>
#include <stdlib.h>

#include "bpf_sys.h"
#include "log.h"
#include "memory.h"

/* Map creation and probe compilation, without any attach logic. */

static size_t aligned(size_t size) {
  return (size + 7) & ~(size_t)7;
}

/*
 * kernel_type picks the kernel map type. A per-CPU map has one value slot per
 * CPU, which is what lets an aggregation update its value without atomics.
 */
static enum bpf_map_type kernel_type(const sema_map *decl) {
  if (decl->kind == SEMA_MAP_ARRAY)
    return decl->percpu ? BPF_MAP_TYPE_PERCPU_ARRAY : BPF_MAP_TYPE_ARRAY;

  return decl->percpu ? BPF_MAP_TYPE_PERCPU_HASH : BPF_MAP_TYPE_HASH;
}

/* Records the semantic context without creating any kernel object. */
void backend_init(backend *b, sema_ctx *ctx, int ring_fd) {
  b->ctx = ctx;
  b->ring_fd = ring_fd;
}

int backend_create_maps(backend *b, sema_ctx *ctx) {
  size_t i;

  b->ctx = ctx;
  b->map_count = ctx->map_count;
  b->maps = xcalloc(ctx->map_count ? ctx->map_count : 1, sizeof(*b->maps));

  for (i = 0; i < ctx->map_count; i++) {
    const sema_map *decl = ctx->maps[i];
    ir_map *map = xcalloc(1, sizeof(*map));
    size_t key_size = aligned(decl->key.size ? decl->key.size : 8);
    size_t value_size = aligned(decl->value.size ? decl->value.size : 8);

    /* Array map keys are always u32 in the kernel. */
    if (decl->kind == SEMA_MAP_ARRAY)
      key_size = 4;

    /* A histogram keys on its bucket index, not on the declared key. */
    if (decl->aggregation == SEMA_AGG_HIST)
      key_size = 8;

    map->fd = bpf_map_create(kernel_type(decl), key_size, value_size, 1024);
    if (map->fd < 0) {
      log_error("cannot create map '%s'\n", decl->name);
      free(map);
      return -1;
    }

    map->decl = decl;
    map->key_size = key_size;
    map->value_size = value_size;
    map->percpu = decl->percpu;
    b->maps[i] = map;
  }

  return 0;
}

void backend_compile_probe(backend *b, const node_t *probe, size_t probe_index,
                           ebpf_t *code) {
  ir_program *prog = ir_program_create(probe);
  size_t i, j;

  ir_lower_indexed(prog, b->ctx, probe_index);
  ir_allocate(prog);

  /* Wire the created fds into the IR maps before emission. */
  for (i = 0; i < prog->map_count; i++) {
    for (j = 0; j < b->map_count; j++) {
      if (b->maps[j]->decl == prog->maps[i]->decl)
        prog->maps[i]->fd = b->maps[j]->fd;
    }
  }

  ir_emit_program(code, prog, b->ring_fd);
  ir_program_destroy(prog);
}

void backend_destroy(backend *b) {
  size_t i;

  for (i = 0; i < b->map_count; i++)
    free(b->maps[i]);
  free(b->maps);
}
