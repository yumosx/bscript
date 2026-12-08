#include "text.h"

#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "log.h"
#include "memory.h"

char *string_duplicate(const char *string) {
  size_t length;
  char *copy;

  if (!string)
    return NULL;

  length = strlen(string) + 1;
  copy = xmalloc(length);
  memcpy(copy, string, length);
  return copy;
}

bool string_equal(const char *left, const char *right) {
  if (!left || !right)
    return left == right;
  return strcmp(left, right) == 0;
}

char *string_unescape(const char *string) {
  const char *src = string;
  char *escaped, *dst;

  if (!string)
    return NULL;

  escaped = xmalloc(strlen(string) + 1);
  dst = escaped;

  while (*src) {
    if (*src != '\\') {
      *dst++ = *src++;
      continue;
    }

    src++;
    switch (*src) {
    case 'n':
      *dst++ = '\n';
      src++;
      break;
    case 'r':
      *dst++ = '\r';
      src++;
      break;
    case 't':
      *dst++ = '\t';
      src++;
      break;
    case '\\':
      *dst++ = '\\';
      src++;
      break;
    case '\0':
      *dst++ = '\\';
      break;
    default:
      *dst++ = *src++;
      break;
    }
  }
  *dst = '\0';
  return escaped;
}

FILE *file_open_format(const char *mode, const char *format, ...) {
  va_list args, copy;
  FILE *file;
  char *path;
  int length;

  va_start(args, format);
  va_copy(copy, args);
  length = vsnprintf(NULL, 0, format, copy);
  va_end(copy);

  if (length < 0) {
    va_end(args);
    return NULL;
  }

  path = xmalloc((size_t)length + 1);
  vsnprintf(path, (size_t)length + 1, format, args);
  va_end(args);

  file = fopen(path, mode);
  free(path);
  return file;
}

/*
 * Reads until EOF instead of trusting the file size. Pseudo files such as the
 * tracefs `format` and `id` files report a size of 0 (and pipes cannot seek at
 * all), so asking for st_size would return an empty string for a file that has
 * hundreds of bytes.
 */
char *file_read_all(const char *path) {
  FILE *file;
  char *content;
  size_t capacity = 4096;
  size_t length = 0;

  file = fopen(path, "rb");
  if (!file) {
    log_error("cannot open '%s': %s\n", path, strerror(errno));
    return NULL;
  }

  content = xmalloc(capacity);

  for (;;) {
    size_t available;
    size_t got;

    /* One byte of the buffer is always kept for the terminator. */
    if (length + 1 == capacity) {
      capacity *= 2;
      content = xrealloc(content, capacity);
    }

    available = capacity - length - 1;
    got = fread(content + length, 1, available, file);
    length += got;

    if (got < available)
      break; /* short read: end of file, or an error reported below */
  }

  if (ferror(file)) {
    log_error("cannot read '%s': %s\n", path, strerror(errno));
    free(content);
    fclose(file);
    return NULL;
  }

  if (fclose(file) != 0) {
    log_error("cannot close '%s': %s\n", path, strerror(errno));
    free(content);
    return NULL;
  }

  content[length] = '\0';
  return content;
}
