#ifndef BSCRIPT_LOG_H
#define BSCRIPT_LOG_H

#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>

#define MAX_ERRNO 4095
#define IS_ERR_VALUE(value) ((value) >= (unsigned long)-MAX_ERRNO)
#define ARRAY_SIZE(array) (sizeof(array) / sizeof((array)[0]))
#define LIST_FOR_EACH(node, head)                                              \
  for ((node) = (head); (node); (node) = (node)->next)

#define log_error(...)                                                         \
  fprintf(stderr, "bscript: error: " __VA_ARGS__)
#define log_warn(...) log_print(LOG_WARN, "bscript: " __VA_ARGS__)
#define log_info(...) log_print(LOG_INFO, "bscript: " __VA_ARGS__)
#define log_debug(...) log_print(LOG_DEBUG, "bscript: " __VA_ARGS__)

static inline bool is_error_or_null(const void *ptr) {
  return !ptr || IS_ERR_VALUE((unsigned long)ptr);
}

static inline void *error_pointer(long error) { return (void *)error; }
static inline long pointer_error(const void *ptr) { return (long)ptr; }
static inline bool is_error(const void *ptr) {
  return IS_ERR_VALUE((unsigned long)ptr);
}

static inline void *error_to_null(void *ptr) {
  if (is_error(ptr))
    errno = -pointer_error(ptr);
  return is_error(ptr) ? NULL : ptr;
}

static inline int set_error_from_negative(int error) {
  if (error < 0)
    errno = -error;
  return error;
}

enum log_level {
  LOG_WARN,
  LOG_INFO,
  LOG_DEBUG,
};

void fatal(const char *format, ...) __attribute__((noreturn, format(printf, 1, 2)));
long error_from_pointer(const void *ptr);
void log_print(enum log_level level, const char *format, ...)
    __attribute__((format(printf, 2, 3)));

#endif
