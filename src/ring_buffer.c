#include "ring_buffer.h"

#include <bpf/libbpf.h>
#include <errno.h>
#include <stdlib.h>

#include "kernel.h"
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
  ring_handler *handler;

  /* The first field of the record identifies the out() call by index. */
  if (size < sizeof(uint64_t))
    return 0;

  {
    uint64_t id = *(uint64_t *)data;
    const char *body = (const char *)data + sizeof(uint64_t);
    size_t index = 0;

    for (handler = out->handlers; handler; handler = handler->next) {
      if (index == id) {
        record_print(stdout, handler->record, handler->format, body,
                     size - sizeof(uint64_t));
        return 0;
      }
      index++;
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
  ring_handler *handler = xcalloc(1, sizeof(*handler));

  handler->record = record;
  handler->format = format;

  /* Append so the index matches the registration order. */
  if (!out->handlers) {
    out->handlers = handler;
  } else {
    ring_handler *tail = out->handlers;
    while (tail->next)
      tail = tail->next;
    tail->next = handler;
  }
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

void ring_output_destroy(ring_output *out) {
  ring_handler *handler = out->handlers, *next;

  while (handler) {
    next = handler->next;
    free((char *)handler->format);
    free(handler);
    handler = next;
  }

  if (out->rb)
    ring_buffer__free(out->rb);
}
