#ifndef BSCRIPT_VECTOR_H
#define BSCRIPT_VECTOR_H

#include <stdbool.h>
#include <stddef.h>

typedef struct vector {
  size_t len;
  size_t cap;
  void **data;
} vec_t;

vec_t *vector_create(void);
void vector_push(vec_t *vector, void *element);
bool vector_contains(const vec_t *vector, const void *element);
bool vector_add_unique(vec_t *vector, void *element);
void vector_destroy(vec_t *vector);

#endif
