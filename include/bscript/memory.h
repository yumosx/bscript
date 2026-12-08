#ifndef BSCRIPT_MEMORY_H
#define BSCRIPT_MEMORY_H

#include <stddef.h>

void *xmalloc(size_t size);
void *xcalloc(size_t count, size_t size);
void *xrealloc(void *ptr, size_t size);
void *xreallocarray(void *ptr, size_t count, size_t size);

void *array_append(void **data, size_t *capacity, size_t element_size,
                   size_t length, size_t max_length, size_t additional);

#endif
