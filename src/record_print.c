#include "record_print.h"

#include <inttypes.h>
#include <string.h>

/*
 * Decodes the packed records emitted by out(). The format string drives the
 * output; each conversion consumes the next field in layout order.
 */

void record_print_field(FILE *stream, const sema_record_field *field,
                        const void *data) {
  const char *bytes = data;

  switch (field->conversion) {
  case 's':
    /* Strings are stored inline, NUL padded to their slot size. */
    fprintf(stream, "%.*s", (int)field->size, bytes);
    break;
  case 'c':
    fprintf(stream, "%c", (int)(uint8_t)bytes[0]);
    break;
  case 'x':
  case 'X': {
    uint64_t value = 0;

    memcpy(&value, bytes, field->size < 8 ? field->size : 8);
    fprintf(stream, field->conversion == 'x' ? "%" PRIx64 : "%" PRIX64, value);
    break;
  }
  case 'u':
  case 'o': {
    uint64_t value = 0;

    memcpy(&value, bytes, field->size < 8 ? field->size : 8);
    fprintf(stream, "%" PRIu64, value);
    break;
  }
  default: {
    int64_t value = 0;

    memcpy(&value, bytes, field->size < 8 ? field->size : 8);
    fprintf(stream, "%" PRId64, value);
    break;
  }
  }
}

void record_print(FILE *stream, const sema_record *record, const char *format,
                  const void *data, size_t size) {
  const char *spec = format;
  size_t index = 0;
  const char *bytes = data;

  (void)size;

  while (*spec) {
    if (*spec != '%') {
      fputc(*spec++, stream);
      continue;
    }

    spec++;

    if (*spec == '%') {
      fputc('%', stream);
      spec++;
      continue;
    }

    /* Skip flags, width, precision and length modifiers. */
    while (*spec == '-' || (*spec >= '0' && *spec <= '9') || *spec == '.' ||
           *spec == 'l' || *spec == 'h' || *spec == 'z')
      spec++;

    if (!*spec)
      break;

    if (index < record->count) {
      const sema_record_field *field = &record->fields[index];

      record_print_field(stream, field, bytes + field->offset);
      index++;
    }

    spec++;
  }

  fflush(stream);
}
