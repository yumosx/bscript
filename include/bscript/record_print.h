#ifndef BSCRIPT_RECORD_PRINT_H
#define BSCRIPT_RECORD_PRINT_H

#include <stdio.h>

#include "sema.h"

/*
 * User-space decoding of perf events produced by out().
 *
 * The sema_record describes the exact byte layout the kernel wrote, so the
 * decoder never touches AST annotations. Kept separate from event_buffer so it
 * can be unit tested with plain byte buffers.
 */

/* Prints one record's fields according to the call's format string. */
void record_print(FILE *stream, const sema_record *record, const char *format,
                  const void *data, size_t size);

/* Formats a single field; exposed for tests. */
void record_print_field(FILE *stream, const sema_record_field *field,
                        const void *data);

#endif
