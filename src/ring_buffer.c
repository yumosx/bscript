#include "ring_buffer.h"

#include <bpf/libbpf.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "bpf_sys.h"
#include "log.h"
#include "memory.h"
#include "record_print.h"

/*
 * Ring buffer output. Events carry the same payload as the perf path, so the
 * record decoder is shared. The ring buffer map needs no perf_event at all,
 * which is what makes it work on hosts that restrict perf output.
 */

static int ring_sample(void *ctx, void *data, size_t size) {
  ring_output *out = ctx;

  /* The first field of the record identifies the out() call by index. */
  if (size < sizeof(uint64_t))
    return 0;

  {
    uint64_t id = *(uint64_t *)data;
    const char *body = (const char *)data + sizeof(uint64_t);
    size_t body_size = size - sizeof(uint64_t);

    if (id < out->handler_count) {
      const ring_handler *handler = &out->handlers[id];

      if (handler->record)
        record_print(stdout, handler->record, handler->format, body, body_size);
    }
  }

  return 0;
}

int ring_output_init(ring_output *out, size_t size) {
  out->mapfd = bpf_map_create(BPF_MAP_TYPE_RINGBUF, 0, 0, (int)size);
  if (out->mapfd < 0) {
    log_error("cannot create ring buffer map\n");
    return -1;
  }

  return 0;
}

void ring_output_register(ring_output *out, const sema_record *record,
                          const char *format) {
  size_t wanted = record->id + 1;

  if (wanted > out->handler_count) {
    out->handlers =
        xreallocarray(out->handlers, wanted, sizeof(*out->handlers));
    memset(out->handlers + out->handler_count, 0,
           (wanted - out->handler_count) * sizeof(*out->handlers));
    out->handler_count = wanted;
  }

  out->handlers[record->id].record = record;
  out->handlers[record->id].format = format;
}

int ring_output_loop(ring_output *out, int *sig) {
  out->rb = ring_buffer__new(out->mapfd, ring_sample, out, NULL);
  if (!out->rb) {
    log_error("cannot create ring buffer reader\n");
    return -1;
  }

  while (!*sig) {
    int ready = ring_buffer__poll(out->rb, 100);

    if (ready < 0 && errno != EINTR)
      return ready;
  }

  return 0;
}

int ring_output_drain(ring_output *out, int timeout_ms) {
  if (!out->rb) {
    out->rb = ring_buffer__new(out->mapfd, ring_sample, out, NULL);
    if (!out->rb) {
      log_error("cannot create ring buffer reader\n");
      return -1;
    }
  }

  for (;;) {
    int ready = ring_buffer__poll(out->rb, timeout_ms);

    if (ready < 0 && errno != EINTR)
      return ready;
    if (ready <= 0)
      return 0; /* nothing left in the ring */

    timeout_ms = 0; /* keep taking what is already queued */
  }
}

void ring_output_destroy(ring_output *out) {
  size_t i;

  for (i = 0; i < out->handler_count; i++)
    free((char *)out->handlers[i].format);
  free(out->handlers);
  out->handlers = NULL;
  out->handler_count = 0;

  if (out->rb) {
    ring_buffer__free(out->rb);
    out->rb = NULL;
  }
}
