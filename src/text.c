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

char *file_read_all(const char *path) {
  FILE *file;
  char *content;
  long file_size;
  size_t bytes_read;

  file = fopen(path, "rb");
  if (!file) {
    log_error("cannot open '%s': %s\n", path, strerror(errno));
    return NULL;
  }

  if (fseek(file, 0, SEEK_END) != 0 || (file_size = ftell(file)) < 0 ||
      fseek(file, 0, SEEK_SET) != 0) {
    log_error("cannot determine size of '%s': %s\n", path, strerror(errno));
    fclose(file);
    return NULL;
  }

  if ((unsigned long)file_size > SIZE_MAX - 1) {
    log_error("file is too large: '%s'\n", path);
    fclose(file);
    return NULL;
  }

  content = xmalloc((size_t)file_size + 1);
  bytes_read = fread(content, 1, (size_t)file_size, file);
  if (bytes_read != (size_t)file_size) {
    log_error("cannot read complete file '%s'\n", path);
    free(content);
    fclose(file);
    return NULL;
  }

  if (fclose(file) != 0) {
    log_error("cannot close '%s': %s\n", path, strerror(errno));
    free(content);
    return NULL;
  }

  content[bytes_read] = '\0';
  return content;
}
