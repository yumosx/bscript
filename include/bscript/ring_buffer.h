#ifndef BSCRIPT_RING_BUFFER_H
#define BSCRIPT_RING_BUFFER_H

#include <stddef.h>

#include "sema.h"

/*
 * BPF ring buffer output, the same channel bpftrace uses instead of perf
 * buffers. The ring is a single BPF_MAP_TYPE_RINGBUF map shared by all probes;
 * user space polls it with libbpf's ring_buffer API.
 *
 * The first eight bytes of every record carry the id of the out() call that
 * produced it, so the handlers are stored by that id. Registering straight from
 * the semantic context keeps the index and the id in step even when an out()
 * call sits inside an if() or an unroll().
 */

struct ring_buffer;

typedef struct ring_handler {
  const sema_record *record;
  const char *format;
} ring_handler;

typedef struct ring_output {
  int mapfd;
  struct ring_buffer *rb;
  ring_handler *handlers; /* indexed by sema_record.id */
  size_t handler_count;
} ring_output;

/* Creates the ring map. The reader is created on first poll. */
int ring_output_init(ring_output *out, size_t size);

/* Registers one out() call under its own record id. */
void ring_output_register(ring_output *out, const sema_record *record,
                          const char *format);

/* Polls until *sig is set. */
int ring_output_loop(ring_output *out, int *sig);

/*
 * Prints the records already queued and returns. Used after END has run, so its
 * output appears before the map dump.
 */
int ring_output_drain(ring_output *out, int timeout_ms);

void ring_output_destroy(ring_output *out);

#endif
