#include "vector.h"

#include <stdint.h>
#include <stdlib.h>

#include "log.h"
#include "memory.h"

#define VECTOR_INITIAL_CAPACITY 16

vec_t *vector_create(void) {
  vec_t *vector = xmalloc(sizeof(*vector));

  vector->data = xcalloc(VECTOR_INITIAL_CAPACITY, sizeof(*vector->data));
  vector->cap = VECTOR_INITIAL_CAPACITY;
  vector->len = 0;
  return vector;
}

void vector_push(vec_t *vector, void *element) {
  size_t new_capacity;
  void **new_data;

  if (vector->len == vector->cap) {
    if (vector->cap > SIZE_MAX / 2)
      fatal("vector capacity overflow\n");

    new_capacity = vector->cap * 2;
    new_data = xreallocarray(vector->data, new_capacity, sizeof(*vector->data));
    vector->data = new_data;
    vector->cap = new_capacity;
  }
  vector->data[vector->len++] = element;
}

bool vector_contains(const vec_t *vector, const void *element) {
  for (size_t i = 0; i < vector->len; i++) {
    if (vector->data[i] == element)
      return true;
  }
  return false;
}

bool vector_add_unique(vec_t *vector, void *element) {
  if (vector_contains(vector, element))
    return false;

  vector_push(vector, element);
  return true;
}

void vector_destroy(vec_t *vector) {
  if (!vector)
    return;

  free(vector->data);
  free(vector);
}
