#include "sema.h"

#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "memory.h"
#include "text.h"

const sema_type sema_type_error = {.kind = SEMA_TYPE_ERROR};
const sema_type sema_type_void = {.kind = SEMA_TYPE_VOID};
const sema_type sema_type_int = {.kind = SEMA_TYPE_INT, .size = 8};

static sema_type type_copy(sema_type type) {
  sema_type copy = type;

  copy.pointee = type.pointee ? string_duplicate(type.pointee) : NULL;
  return copy;
}

void sema_type_release(sema_type *type) {
  free(type->pointee);
  type->pointee = NULL;
}

static void type_release(sema_type *type) {
  sema_type_release(type);
}

sema_ctx *sema_ctx_create(void) {
  sema_ctx *ctx = xcalloc(1, sizeof(*ctx));

  ctx->global = xcalloc(1, sizeof(*ctx->global));
  return ctx;
}

/* Frees the symbols only; the scope struct is owned by the caller. */
static void scope_release_symbols(sema_scope *scope) {
  size_t i;

  if (!scope)
    return;

  for (i = 0; i < scope->count; i++) {
    free(scope->symbols[i].name);
    type_release(&scope->symbols[i].type);
  }

  free(scope->symbols);
  scope->symbols = NULL;
  scope->count = 0;
}

void sema_ctx_destroy(sema_ctx *ctx) {
  size_t i;

  if (!ctx)
    return;

  for (i = 0; i < ctx->map_count; i++) {
    free(ctx->maps[i]->name);
    type_release(&ctx->maps[i]->key);
    type_release(&ctx->maps[i]->value);
    free(ctx->maps[i]);
  }
  free(ctx->maps);

  for (i = 0; i < ctx->type_count; i++)
    type_release(&ctx->types[i].type);
  free(ctx->types);

  for (i = 0; i < ctx->record_count; i++)
    free(ctx->records[i].fields);
  free(ctx->records);

  for (i = 0; i < ctx->diag_count; i++)
    free(ctx->diags[i].message);
  free(ctx->diags);

  for (i = 0; i < ctx->scope_count; i++) {
    scope_release_symbols(ctx->scopes[i]);
    free(ctx->scopes[i]);
  }
  free(ctx->scopes);

  scope_release_symbols(ctx->global);
  free(ctx->global);
  free(ctx);
}

const char *sema_type_name(const sema_type *type) {
  if (!type)
    return "<none>";

  switch (type->kind) {
  case SEMA_TYPE_INT:
    return "int";
  case SEMA_TYPE_STR:
    return "str";
  case SEMA_TYPE_PTR:
    return "ptr";
  case SEMA_TYPE_REC:
    return "rec";
  case SEMA_TYPE_MAP:
    return "map";
  case SEMA_TYPE_VOID:
    return "void";
  case SEMA_TYPE_ERROR:
  default:
    return "<error>";
  }
}

sema_symbol *sema_scope_lookup_local(sema_scope *scope, const char *name) {
  size_t i;

  if (!scope)
    return NULL;

  for (i = scope->count; i > 0; i--) {
    if (strcmp(scope->symbols[i - 1].name, name) == 0)
      return &scope->symbols[i - 1];
  }

  return NULL;
}

sema_symbol *sema_scope_lookup(sema_scope *scope, const char *name) {
  sema_symbol *symbol;

  for (; scope; scope = scope->parent) {
    symbol = sema_scope_lookup_local(scope, name);
    if (symbol)
      return symbol;
  }

  return NULL;
}

sema_map *sema_find_map(sema_ctx *ctx, const char *name) {
  size_t i;

  for (i = 0; i < ctx->map_count; i++) {
    if (strcmp(ctx->maps[i]->name, name) == 0)
      return ctx->maps[i];
  }

  return NULL;
}

const sema_record *sema_find_record(const sema_ctx *ctx, const node_t *call) {
  size_t i;

  for (i = 0; i < ctx->record_count; i++) {
    if (ctx->records[i].call == call)
      return &ctx->records[i];
  }

  return NULL;
}

sema_type sema_type_of(const sema_ctx *ctx, const node_t *node) {
  size_t i;

  for (i = ctx->type_count; i > 0; i--) {
    if (ctx->types[i - 1].node == node)
      return ctx->types[i - 1].type;
  }

  return sema_type_error;
}

void sema_diag_print(const sema_ctx *ctx, const char *filename, FILE *stream) {
  size_t i;

  for (i = 0; i < ctx->diag_count; i++) {
    const sema_diag *diag = &ctx->diags[i];

    fprintf(stream, "%s:%zu:%zu: %s: %s\n", filename, diag->pos.line,
            diag->pos.column,
            diag->severity == SEMA_DIAG_ERROR ? "error" : "warning",
            diag->message);
  }
}

/* Internal helpers shared with sema_check.c. */

sema_type sema_type_copy(sema_type type) {
  return type_copy(type);
}

sema_type sema_type_str(size_t size) {
  sema_type type = {.kind = SEMA_TYPE_STR, .size = size};
  return type;
}

sema_type sema_type_ptr(const char *pointee) {
  sema_type type = {.kind = SEMA_TYPE_PTR, .size = 8};

  type.pointee = pointee ? string_duplicate(pointee) : NULL;
  return type;
}

sema_symbol *sema_scope_declare(sema_scope *scope, const char *name,
                                sema_symbol_kind kind, sema_type type,
                                source_pos_t pos) {
  sema_symbol *symbol;

  /* array_append() returns the new slot, not the array base. */
  symbol = array_append((void **)&scope->symbols, &scope->capacity,
                        sizeof(*scope->symbols), scope->count, SIZE_MAX, 1);
  scope->count++;
  memset(symbol, 0, sizeof(*symbol));

  symbol->name = string_duplicate(name);
  symbol->kind = kind;
  symbol->type = type_copy(type);
  symbol->pos = pos;
  return symbol;
}

/* Takes ownership of `type`; the entry releases it with the context. */
void sema_record_type(sema_ctx *ctx, const node_t *node, sema_type type) {
  sema_type_entry *entry;

  if (!node)
    return;

  entry = array_append((void **)&ctx->types, &ctx->type_capacity,
                       sizeof(*ctx->types), ctx->type_count, SIZE_MAX, 1);
  ctx->type_count++;

  entry->node = node;
  entry->type = type;
}

void sema_report(sema_ctx *ctx, sema_diag_severity severity,
                 sema_diag_category category, source_pos_t pos,
                 const char *format, ...) {
  sema_diag *slot;
  va_list arguments, copy;
  int length;

  va_start(arguments, format);
  va_copy(copy, arguments);
  length = vsnprintf(NULL, 0, format, copy);
  va_end(copy);

  if (length < 0) {
    va_end(arguments);
    return;
  }

  slot = array_append((void **)&ctx->diags, &ctx->diag_capacity,
                      sizeof(*ctx->diags), ctx->diag_count, SIZE_MAX, 1);
  ctx->diag_count++;

  slot->message = xmalloc((size_t)length + 1);
  vsnprintf(slot->message, (size_t)length + 1, format, arguments);
  va_end(arguments);

  slot->severity = severity;
  slot->category = category;
  slot->pos = pos;

  if (severity == SEMA_DIAG_ERROR)
    ctx->error_count++;
}

sema_scope *sema_add_scope(sema_ctx *ctx) {
  sema_scope **slot =
      array_append((void **)&ctx->scopes, &ctx->scope_capacity,
                   sizeof(*ctx->scopes), ctx->scope_count, SIZE_MAX, 1);
  sema_scope *scope = xcalloc(1, sizeof(*scope));

  ctx->scope_count++;
  scope->parent = ctx->global;
  *slot = scope;
  return scope;
}

sema_map *sema_add_map(sema_ctx *ctx, sema_map *map) {
  sema_map **slot =
      array_append((void **)&ctx->maps, &ctx->map_capacity, sizeof(*ctx->maps),
                   ctx->map_count, SIZE_MAX, 1);
  ctx->map_count++;
  *slot = map;
  return map;
}
