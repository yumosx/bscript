#include "record_print.h"

#include <ctype.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

/*
 * Decodes the packed records emitted by out(). The format string drives the
 * output; each conversion consumes the next field in layout order.
 *
 * A conversion is reprinted through printf with the field's value widened to
 * 64 bits, so the script's own flags, width and precision apply unchanged and
 * the record layout stays the only thing this file knows about.
 */

/* Longest specifier we rebuild: "%" + flags + width + precision + modifiers. */
#define SPEC_MAX 40

static bool is_length_modifier(char c) {
  return c == 'l' || c == 'h' || c == 'z' || c == 'j' || c == 't' || c == 'L' ||
         c == 'q';
}

static bool is_integer_conversion(char c) {
  return c == 'd' || c == 'i' || c == 'u' || c == 'x' || c == 'X' || c == 'o';
}

/*
 * Rebuilds the conversion so printf reads the value this file extracted:
 * length modifiers are dropped, integers get "ll", and a `%s` without a
 * precision gets ".*" bound to the field size so it cannot run past the slot.
 * `needs_size` reports whether that extra argument must be passed.
 */
static void rebuild_spec(char *out, size_t capacity, const char *spec,
                         size_t length, size_t field_size, bool *needs_size) {
  char conversion = spec[length - 1];
  size_t i = 0, written = 0;

  *needs_size = false;

  while (i < length - 1 && written + 1 < capacity) {
    char c = spec[i++];

    if (is_length_modifier(c))
      continue;

    out[written++] = c;
  }

  if (is_integer_conversion(conversion)) {
    if (written + 2 < capacity) {
      out[written++] = 'l';
      out[written++] = 'l';
    }
  } else if (conversion == 's' && !memchr(spec, '.', length) && field_size &&
             written + 2 < capacity) {
    /* The slot is NUL padded, so the size is only an upper bound. */
    out[written++] = '.';
    out[written++] = '*';
    *needs_size = true;
  }

  if (written + 1 < capacity) {
    out[written++] = conversion;
    out[written] = '\0';
  } else {
    out[capacity - 2] = conversion;
    out[capacity - 1] = '\0';
  }
}

static uint64_t load_value(const sema_record_field *field, const void *data) {
  uint64_t value = 0;
  size_t size = field->size < sizeof(value) ? field->size : sizeof(value);

  if (size)
    memcpy(&value, data, size);
  return value;
}

void record_print_field(FILE *stream, const sema_record_field *field,
                        const char *spec, size_t length, const void *data) {
  char rebuilt[SPEC_MAX];
  bool needs_size;
  uint64_t value;

  if (!spec || length < 2) {
    spec = "%d";
    length = 2;
  }

  rebuild_spec(rebuilt, sizeof(rebuilt), spec, length, field->size,
               &needs_size);
  value = load_value(field, data);

  switch (field->conversion) {
  case 's':
    if (needs_size)
      fprintf(stream, rebuilt, (int)field->size, (const char *)data);
    else
      fprintf(stream, rebuilt, (const char *)data);
    break;
  case 'c':
    fprintf(stream, rebuilt, (int)(uint8_t)*(const char *)data);
    break;
  default:
    if (field->conversion == 'd' || field->conversion == 'i')
      fprintf(stream, rebuilt, (long long)(int64_t)value);
    else
      fprintf(stream, rebuilt, (unsigned long long)value);
    break;
  }
}

/* Length of the conversion starting at `spec`, or 0 when unsupported. */
static size_t conversion_length(const char *spec) {
  size_t i = 1;

  while (spec[i] && strchr("-+ #0", spec[i]))
    i++;

  while (isdigit((unsigned char)spec[i]))
    i++;

  if (spec[i] == '.') {
    i++;
    while (isdigit((unsigned char)spec[i]))
      i++;
  }

  while (is_length_modifier(spec[i]))
    i++;

  switch (spec[i]) {
  case 'd':
  case 'i':
  case 'u':
  case 'x':
  case 'X':
  case 'o':
  case 'c':
  case 's':
    return i + 1;
  default:
    return 0;
  }
}

void record_print(FILE *stream, const sema_record *record, const char *format,
                  const void *data, size_t size) {
  const char *spec = format;
  size_t index = 0;

  (void)size;

  while (*spec) {
    size_t length;

    if (*spec != '%') {
      fputc(*spec++, stream);
      continue;
    }

    if (spec[1] == '%') {
      fputc('%', stream);
      spec += 2;
      continue;
    }

    length = conversion_length(spec);
    if (!length) {
      /* Unknown conversion: print it verbatim and move on. */
      fputc(*spec++, stream);
      continue;
    }

    if (record && index < record->count) {
      const sema_record_field *field = &record->fields[index];

      record_print_field(stream, field, spec, length,
                         (const char *)data + field->offset);
      index++;
    }

    spec += length;
  }

  fflush(stream);
}
