#ifndef BSCRIPT_SEMA_H
#define BSCRIPT_SEMA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

#include "ast.h"
#include "lexer.h"

/*
 * Semantic analysis.
 *
 * The AST stays read-only. sema_analyze() walks it and fills a sema_ctx with
 * types, scopes, map descriptors and diagnostics; the IR stage consumes that
 * context instead of node annotations. Nothing here allocates stack slots,
 * registers or map file descriptors.
 *
 * Design contract: docs/semantic-analysis.md
 */

/* Semantic types. These are value categories, not AST node kinds. */
typedef enum sema_type_kind {
  SEMA_TYPE_ERROR = 0, /* suppresses follow-up diagnostics */
  SEMA_TYPE_VOID,      /* statements and builtins without a value */
  SEMA_TYPE_INT,       /* signed 64-bit scalar */
  SEMA_TYPE_STR,       /* fixed-size NUL-terminated byte sequence */
  SEMA_TYPE_PTR,       /* kernel pointer produced by a cast */
  SEMA_TYPE_REC,       /* packed record for out() */
  SEMA_TYPE_MAP,       /* only used inside symbol entries */
} sema_type_kind;

typedef struct sema_type {
  sema_type_kind kind;
  size_t size;   /* semantic size in bytes; 0 for INT/VOID/ERROR */
  size_t offset; /* field byte offset within its record or struct */
  bool is_signed;
  char *pointee; /* SEMA_TYPE_PTR: BTF struct name, owned */

  /* String fields only: 1 = inline bytes, 2 = pointer to bytes. */
  unsigned string_storage;
} sema_type;

/* Maps are declared at top level with `map name: value[key];`. */
typedef enum sema_map_kind {
  SEMA_MAP_HASH,
  SEMA_MAP_ARRAY,
} sema_map_kind;

/*
 * How a map accumulates. `count()` stores one count per key; `hist()` stores
 * one count per log2 bucket of the key, so its kernel key is the bucket index
 * and not the declared key type. Mixing the two on one map is rejected.
 */
typedef enum sema_map_aggregation {
  SEMA_AGG_NONE, /* plain map, assigned by the script */
  SEMA_AGG_COUNT,
  SEMA_AGG_HIST,
} sema_map_aggregation;

typedef struct sema_map {
  char *name;
  sema_map_kind kind;
  sema_type key;
  sema_type value;
  sema_map_aggregation aggregation;

  /*
   * Per-CPU maps give every CPU its own value slot. An aggregation is
   * per-CPU because its read-modify-write would otherwise lose updates on
   * SMP hosts; the kernel needs no atomics when each CPU owns its slot, and
   * user space sums the slots when the map is printed.
   */
  bool percpu;

  source_pos_t pos;
  bool used;
} sema_map;

typedef enum sema_symbol_kind {
  SEMA_SYMBOL_VAR,
  SEMA_SYMBOL_MAP,
} sema_symbol_kind;

typedef struct sema_symbol {
  char *name;
  sema_symbol_kind kind;
  sema_type type;
  sema_map *map; /* SEMA_SYMBOL_MAP only */
  source_pos_t pos;
  bool used;
} sema_symbol;

/* One scope per probe; map names live in the shared global scope. */
typedef struct sema_scope {
  sema_symbol *symbols;
  size_t count;
  size_t capacity;
  struct sema_scope *parent;
} sema_scope;

typedef enum sema_diag_severity {
  SEMA_DIAG_WARNING,
  SEMA_DIAG_ERROR,
} sema_diag_severity;

typedef enum sema_diag_category {
  SEMA_DIAG_SCRIPT,      /* the script itself is wrong */
  SEMA_DIAG_ENVIRONMENT, /* tracefs/BTF lookup failed */
  SEMA_DIAG_UNSUPPORTED, /* valid syntax, backend cannot do it yet */
} sema_diag_category;

typedef struct sema_diag {
  sema_diag_severity severity;
  sema_diag_category category;
  source_pos_t pos;
  char *message;
} sema_diag;

/* Layout of one out()/printf() record, in argument order. */
typedef struct sema_record_field {
  const node_t *arg; /* the value expression */
  sema_type type;    /* borrowed from the type table */
  size_t offset;     /* byte offset inside the record */
  size_t size;       /* storage size, aligned to 8 bytes */
  char conversion;   /* 'd', 's', 'c', ... for the user-space decoder */
} sema_record_field;

typedef struct sema_record {
  const node_t *call; /* the out()/printf() call */
  sema_record_field *fields;
  size_t count;
  size_t size; /* total record size in bytes */
  size_t id;   /* index in the context, used as the ring buffer call id */
} sema_record;

/* Node-keyed type table: the AST is never annotated in place. */
typedef struct sema_type_entry {
  const node_t *node;
  sema_type type;
} sema_type_entry;

typedef struct sema_ctx {
  sema_scope *global;  /* declared maps */
  sema_scope **scopes; /* one per probe, owned by the context */
  size_t scope_count;
  size_t scope_capacity;

  sema_map **maps; /* declaration order */
  size_t map_count;
  size_t map_capacity;

  sema_type_entry *types;
  size_t type_count;
  size_t type_capacity;

  sema_record *records; /* one per out()/printf() call */
  size_t record_count;
  size_t record_capacity;

  sema_diag *diags;
  size_t diag_count;
  size_t diag_capacity;
  size_t error_count;

  /*
   * Kernel type provider for args->field and struct field access. Opaque here
   * to keep sema.h independent of the kernel layer; see kernel_types.h.
   */
  const void *kernel_types;
} sema_ctx;

sema_ctx *sema_ctx_create(void);
void sema_ctx_destroy(sema_ctx *ctx);

/* Analyzes a whole program. Returns ctx->error_count. */
size_t sema_analyze(sema_ctx *ctx, node_t *program);

void sema_diag_print(const sema_ctx *ctx, const char *filename, FILE *stream);

/* Lookups used by the analyzer, the tests and later stages. */
sema_symbol *sema_scope_lookup(sema_scope *scope, const char *name);
sema_symbol *sema_scope_lookup_local(sema_scope *scope, const char *name);
sema_map *sema_find_map(sema_ctx *ctx, const char *name);
const sema_record *sema_find_record(const sema_ctx *ctx, const node_t *call);
sema_type sema_type_of(const sema_ctx *ctx, const node_t *node);
const char *sema_type_name(const sema_type *type);
void sema_type_release(sema_type *type);

extern const sema_type sema_type_error;
extern const sema_type sema_type_void;
extern const sema_type sema_type_int;

#endif
