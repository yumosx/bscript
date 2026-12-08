#ifndef BSCRIPT_RECORD_PRINT_H
#define BSCRIPT_RECORD_PRINT_H

#include <stddef.h>
#include <stdio.h>

#include "sema.h"

/*
 * User-space decoding of the ring buffer records produced by out().
 *
 * The sema_record describes the exact byte layout the kernel wrote, so the
 * decoder never touches AST annotations. Kept separate from the ring buffer so
 * it can be unit tested with plain byte buffers.
 */

/*
 * Prints `record` according to `format`. The payload starts at record field 0;
 * every conversion consumes the next field. Flags, width and precision of each
 * conversion are applied as printf would apply them, which is what makes
 * `%-18d` align columns.
 */
void record_print(FILE *stream, const sema_record *record, const char *format,
                  const void *data, size_t size);

/*
 * Prints one field using the conversion `spec` (`length` bytes, starting at
 * '%'). Exposed for tests.
 */
void record_print_field(FILE *stream, const sema_record_field *field,
                        const char *spec, size_t length, const void *data);

#endif
