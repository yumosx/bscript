#include "log.h"

#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

void fatal(const char *format, ...) {
  va_list args;

  fputs("bscript: fatal: ", stderr);
  va_start(args, format);
  vfprintf(stderr, format, args);
  va_end(args);
  exit(EXIT_FAILURE);
}

long error_from_pointer(const void *ptr) {
  if (!is_error_or_null(ptr))
    return 0;
  if (is_error(ptr))
    errno = -pointer_error(ptr);
  return -errno;
}

static enum log_level configured_level(void) {
  static enum log_level level = LOG_INFO;
  static bool initialized;
  const char *value;

  if (initialized)
    return level;
  initialized = true;

  value = getenv("BSCRIPT_LOG_LEVEL");
  if (!value)
    return level;

  if (strcmp(value, "warn") == 0)
    level = LOG_WARN;
  else if (strcmp(value, "info") == 0)
    level = LOG_INFO;
  else if (strcmp(value, "debug") == 0)
    level = LOG_DEBUG;
  else
    log_error("invalid BSCRIPT_LOG_LEVEL '%s'; expected warn, info, or debug\n",
              value);
  return level;
}

void log_print(enum log_level level, const char *format, ...) {
  va_list args;
  int saved_errno;

  if (level > configured_level())
    return;

  saved_errno = errno;
  va_start(args, format);
  vfprintf(stderr, format, args);
  va_end(args);
  errno = saved_errno;
}
