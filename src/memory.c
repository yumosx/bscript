#include "memory.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "log.h"

static void *allocation_pointer(void *base, size_t length,
                                size_t element_size) {
  return (unsigned char *)base + length * element_size;
}

void *xmalloc(size_t size) {
  void *ptr = malloc(size ? size : 1);

  if (!ptr)
    fatal("memory allocation failed for %zu bytes\n", size);
  return ptr;
}

void *xcalloc(size_t count, size_t size) {
  void *ptr;

  if (size && count > SIZE_MAX / size)
    fatal("memory allocation size overflow: %zu elements of %zu bytes\n", count,
          size);

  ptr = calloc(count ? count : 1, size ? size : 1);
  if (!ptr)
    fatal("memory allocation failed for %zu elements of %zu bytes\n", count,
          size);
  return ptr;
}

void *xrealloc(void *ptr, size_t size) {
  void *new_ptr = realloc(ptr, size ? size : 1);

  if (!new_ptr)
    fatal("memory reallocation failed for %zu bytes\n", size);
  return new_ptr;
}

void *xreallocarray(void *ptr, size_t count, size_t size) {
  if (size && count > SIZE_MAX / size)
    fatal("memory reallocation size overflow: %zu elements of %zu bytes\n",
          count, size);
  return xrealloc(ptr, count * size);
}

void *array_append(void **data, size_t *capacity, size_t element_size,
                   size_t length, size_t max_length, size_t additional) {
  size_t required, new_capacity, old_bytes, new_bytes;
  unsigned char *new_data;

  if (!data || !capacity || !element_size || length > *capacity ||
      length > max_length || *capacity > max_length ||
      additional > max_length - length)
    return NULL;
  if (length > SIZE_MAX / element_size)
    return NULL;

  required = length + additional;
  if (required <= *capacity) {
    if (!*data)
      return NULL;
    return allocation_pointer(*data, length, element_size);
  }

  new_capacity = *capacity ? *capacity + *capacity / 4 : 16;
  if (new_capacity < 16)
    new_capacity = 16;
  if (new_capacity < required)
    new_capacity = required;
  if (new_capacity > max_length)
    new_capacity = max_length;

  if (new_capacity > SIZE_MAX / element_size ||
      *capacity > SIZE_MAX / element_size)
    return NULL;

  old_bytes = *capacity * element_size;
  new_bytes = new_capacity * element_size;
  new_data = realloc(*data, new_bytes);
  if (!new_data)
    return NULL;

  memset(new_data + old_bytes, 0, new_bytes - old_bytes);
  *data = new_data;
  *capacity = new_capacity;
  return new_data + length * element_size;
}
