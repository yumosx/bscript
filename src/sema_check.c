#include <ctype.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kernel_types.h"
#include "log.h"
#include "memory.h"
#include "sema_internal.h"
#include "text.h"

/*
 * The AST walk. Every expression gets a type in ctx->types; statements get
 * SEMA_TYPE_VOID. Errors produce SEMA_TYPE_ERROR so one bad expression does not
 * cascade into a stream of follow-up messages.
 */

#define SEMA_STR_DEFAULT 64
#define SEMA_COMM_SIZE 16
#define SEMA_MAX_UNROLL 512
#define SEMA_MAX_STRING 512 /* literal cap, keeps records small */
#define SEMA_STACK_BUDGET 512
#define SEMA_MAX_MAP_VALUE 512
/*
 * Nested counted loops cost the verifier a full walk per level, so the depth is
 * capped rather than left to run out of instructions.
 */
#define SEMA_MAX_LOOP_NESTING 4
/*
 * The verifier walks a counted loop iteration by iteration until a state
 * repeats, so a wide constant range turns into verifier time. Above this trip
 * count the script still compiles, but the cost is worth a warning.
 */
#define SEMA_FOR_TRIP_WARNING 4096

typedef struct analyzer {
  sema_ctx *ctx;
  sema_scope *scope;
  const node_t *probe; /* NULL while reading top-level declarations */
  /* Variables of the loops being analyzed now, outermost first. */
  const char *loop_vars[SEMA_MAX_LOOP_NESTING];
  size_t loop_depth;
} analyzer;

typedef enum probe_kind {
  PROBE_KIND_NONE,
  PROBE_KIND_TRACEPOINT,
  PROBE_KIND_KPROBE,
  PROBE_KIND_BEGIN,
  PROBE_KIND_END,
} probe_kind;

static probe_kind probe_kind_of(const node_t *probe) {
  if (!probe)
    return PROBE_KIND_NONE;

  switch (probe->type) {
  case NODE_PROBE:
    return PROBE_KIND_TRACEPOINT;
  case NODE_KPROBE:
    return PROBE_KIND_KPROBE;
  case NODE_TEST:
    return strcmp(probe->probe.name, "BEGIN") == 0 ? PROBE_KIND_BEGIN
                                                   : PROBE_KIND_END;
  default:
    return PROBE_KIND_NONE;
  }
}

static const char *probe_kind_name(probe_kind kind) {
  switch (kind) {
  case PROBE_KIND_TRACEPOINT:
    return "probe";
  case PROBE_KIND_KPROBE:
    return "kprobe";
  case PROBE_KIND_BEGIN:
    return "BEGIN";
  case PROBE_KIND_END:
    return "END";
  default:
    return "top level";
  }
}

static void error(analyzer *a, source_pos_t pos, const char *format, ...)
    __attribute__((format(printf, 3, 4)));

static void error(analyzer *a, source_pos_t pos, const char *format, ...) {
  va_list arguments, copy;
  char message[512];
  int length;

  va_start(arguments, format);
  va_copy(copy, arguments);
  length = vsnprintf(NULL, 0, format, copy);
  va_end(copy);
  if (length < 0) {
    va_end(arguments);
    return;
  }
  if ((size_t)length >= sizeof(message))
    length = sizeof(message) - 1;
  vsnprintf(message, (size_t)length + 1, format, arguments);
  va_end(arguments);

  sema_report(a->ctx, SEMA_DIAG_ERROR, SEMA_DIAG_SCRIPT, pos, "%s", message);
}

static void unsupported(analyzer *a, source_pos_t pos, const char *format, ...)
    __attribute__((format(printf, 3, 4)));

static void unsupported(analyzer *a, source_pos_t pos, const char *format,
                        ...) {
  va_list arguments, copy;
  char message[512];
  int length;

  va_start(arguments, format);
  va_copy(copy, arguments);
  length = vsnprintf(NULL, 0, format, copy);
  va_end(copy);
  if (length < 0) {
    va_end(arguments);
    return;
  }
  if ((size_t)length >= sizeof(message))
    length = sizeof(message) - 1;
  vsnprintf(message, (size_t)length + 1, format, arguments);
  va_end(arguments);

  sema_report(a->ctx, SEMA_DIAG_ERROR, SEMA_DIAG_UNSUPPORTED, pos, "%s",
              message);
}

/* Builtin functions */

typedef struct builtin {
  const char *name;
  int min_args;
  int max_args; /* -1 means variadic */
  sema_type_kind result;
  size_t result_size;
  unsigned allowed; /* bitmask of probe_kind */
} builtin;

#define P_ALL 0xffu
#define P_PROBES ((1u << PROBE_KIND_TRACEPOINT) | (1u << PROBE_KIND_KPROBE))

static const builtin builtins[] = {
    {"pid", 0, 0, SEMA_TYPE_INT, 0, P_PROBES},
    {"tid", 0, 0, SEMA_TYPE_INT, 0, P_PROBES},
    {"uid", 0, 0, SEMA_TYPE_INT, 0, P_PROBES},
    {"gid", 0, 0, SEMA_TYPE_INT, 0, P_PROBES},
    {"cpu", 0, 0, SEMA_TYPE_INT, 0, P_PROBES},
    {"ns", 0, 0, SEMA_TYPE_INT, 0, P_PROBES},
    {"comm", 0, 0, SEMA_TYPE_STR, SEMA_COMM_SIZE, P_PROBES},
    {"strcmp", 2, 2, SEMA_TYPE_INT, 0, P_ALL},
    {"out", 1, -1, SEMA_TYPE_VOID, 0, P_ALL},
    {"printf", 1, -1, SEMA_TYPE_VOID, 0, P_ALL},
};

static const builtin *find_builtin(const char *name) {
  size_t i;

  for (i = 0; i < ARRAY_SIZE(builtins); i++) {
    if (strcmp(builtins[i].name, name) == 0)
      return &builtins[i];
  }

  return NULL;
}

/* out() / printf() format strings */

typedef enum fmt_kind {
  FMT_INT,
  FMT_STR,
  FMT_CHAR,
} fmt_kind;

static bool type_matches_fmt(sema_type_kind type, fmt_kind fmt) {
  switch (fmt) {
  case FMT_INT:
  case FMT_CHAR:
    return type == SEMA_TYPE_INT;
  case FMT_STR:
    return type == SEMA_TYPE_STR;
  }

  return false;
}

static const char *fmt_name(fmt_kind fmt) {
  switch (fmt) {
  case FMT_INT:
    return "an int";
  case FMT_CHAR:
    return "an int (character)";
  case FMT_STR:
    return "a str";
  }

  return "a value";
}

/*
 * Walks one conversion specification starting at `%`. Returns the number of
 * consumed characters, or 0 when the specification is not supported. `%%`
 * yields FMT-kind counting skipped by the caller through *is_literal.
 */
static size_t scan_conversion(const char *spec, fmt_kind *kind,
                              bool *is_literal) {
  size_t i = 1;

  *is_literal = false;

  if (spec[i] == '%') {
    *is_literal = true;
    return i + 1;
  }

  /* Flags; `0` is consumed as one, so a padded width still parses. */
  while (spec[i] == '-' || spec[i] == '+' || spec[i] == ' ' || spec[i] == '#' ||
         spec[i] == '0')
    i++;

  while (isdigit((unsigned char)spec[i]))
    i++;

  if (spec[i] == '.') {
    i++;
    while (isdigit((unsigned char)spec[i]))
      i++;
  }

  /* Length modifiers are accepted for integers only; checked below. */
  while (spec[i] == 'l' || spec[i] == 'h' || spec[i] == 'z')
    i++;

  switch (spec[i]) {
  case 'd':
  case 'i':
  case 'u':
  case 'x':
  case 'X':
  case 'o':
    *kind = FMT_INT;
    return i + 1;
  case 'c':
    *kind = FMT_CHAR;
    return i + 1;
  case 's':
    *kind = FMT_STR;
    return i + 1;
  default:
    return 0;
  }
}

static size_t count_args(const node_t *args) {
  size_t count = 0;
  const node_t *arg;

  for (arg = args; arg; arg = arg->next)
    count++;

  return count;
}

/* Records are packed in 8-byte slots, matching the eBPF stack alignment. */
#define SEMA_RECORD_ALIGN 8

static size_t record_storage_size(sema_type type) {
  size_t size = type.kind == SEMA_TYPE_INT ? 8 : type.size;

  if (size == 0)
    size = 8; /* error-typed values keep the layout computable */

  return (size + SEMA_RECORD_ALIGN - 1) & ~(size_t)(SEMA_RECORD_ALIGN - 1);
}

static void record_add_field(sema_record *record, const node_t *arg,
                             sema_type type, char conversion) {
  sema_record_field *fields =
      xrealloc(record->fields, (record->count + 1) * sizeof(*fields));
  sema_record_field *field;

  record->fields = fields;
  field = &record->fields[record->count++];

  field->arg = arg;
  field->type = type;
  field->conversion = conversion;
  field->offset = record->size;
  field->size = record_storage_size(type);

  record->size += field->size;
}

static void ctx_add_record(sema_ctx *ctx, sema_record *record) {
  record->id = ctx->record_count;
  ctx->records =
      xreallocarray(ctx->records, ctx->record_count + 1, sizeof(*ctx->records));
  ctx->records[ctx->record_count++] = *record;
}

/*
 * Validates the format string and, when it is consistent, records the packed
 * layout of the emitted event for the backend.
 */
static void check_output_call(analyzer *a, const node_t *call) {
  const node_t *format = call->call.args;
  const node_t *argument;
  const char *spec;
  size_t index = 0;
  sema_record layout = {.call = call};
  bool valid = true;

  if (!format)
    return;

  if (format->type != NODE_STR) {
    error(a, format->pos,
          "%s() needs a string literal as its format so the argument types can "
          "be checked",
          call->name);
    return;
  }

  argument = format->next;

  for (spec = format->name; *spec;) {
    fmt_kind kind;
    bool is_literal;
    size_t length;
    sema_type type;

    if (*spec != '%') {
      spec++;
      continue;
    }

    length = scan_conversion(spec, &kind, &is_literal);
    if (!length) {
      error(a, format->pos, "unsupported conversion '%.2s' in %s() format",
            spec, call->name);
      valid = false;
      break;
    }

    if (is_literal) {
      spec += length;
      continue;
    }

    index++;
    if (!argument) {
      error(a, format->pos,
            "%s() format expects more arguments: conversion %zu has no value",
            call->name, index);
      valid = false;
      break;
    }

    type = sema_type_of(a->ctx, argument);
    if (type.kind != SEMA_TYPE_ERROR && !type_matches_fmt(type.kind, kind)) {
      error(a, argument->pos, "%s() conversion %zu ('%%%c') expects %s, got %s",
            call->name, index, spec[length - 1], fmt_name(kind),
            sema_type_name(&type));
      valid = false;
    }

    record_add_field(&layout, argument, type, spec[length - 1]);

    argument = argument->next;
    spec += length;
  }

  if (argument && valid) {
    error(a, argument->pos,
          "%s() has %zu value arguments but the format uses "
          "only %zu",
          call->name, count_args(format->next), index);
    valid = false;
  }

  if (valid)
    ctx_add_record(a->ctx, &layout);
  else
    free(layout.fields);
}

/* Expressions */

static sema_type analyze_expr(analyzer *a, const node_t *node);

static sema_type record_borrowed(analyzer *a, const node_t *node,
                                 const sema_type *type);

/*
 * Transfers `type` to the context and returns it as a borrowed value. Types
 * built inline do not leak; callers must not release the returned value.
 */
static sema_type record(analyzer *a, const node_t *node, sema_type type) {
  sema_record_type(a->ctx, node, type);
  return type;
}

static sema_type analyze_call(analyzer *a, const node_t *call) {
  const builtin *bi = find_builtin(call->name);
  const node_t *arg;
  probe_kind kind = probe_kind_of(a->probe);
  size_t count = count_args(call->call.args);

  LIST_FOR_EACH(arg, call->call.args) {
    analyze_expr(a, arg);
  }

  if (!bi) {
    error(a, call->pos, "unknown function '%s()'", call->name);
    return record(a, call, sema_type_error);
  }

  if (!(bi->allowed & (1u << kind))) {
    error(a, call->pos, "%s() is not available in %s", call->name,
          probe_kind_name(kind));
    return record(a, call, sema_type_error);
  }

  if (count < (size_t)bi->min_args ||
      (bi->max_args >= 0 && count > (size_t)bi->max_args)) {
    error(a, call->pos, "%s() expects %d argument(s), got %zu", call->name,
          bi->min_args, count);
    return record(a, call, sema_type_error);
  }

  if (bi->result == SEMA_TYPE_VOID) {
    check_output_call(a, call);
    return record(a, call, sema_type_void);
  }

  if (strcmp(call->name, "strcmp") == 0) {
    LIST_FOR_EACH(arg, call->call.args) {
      sema_type type = sema_type_of(a->ctx, arg);
      if (type.kind != SEMA_TYPE_STR && type.kind != SEMA_TYPE_ERROR)
        error(a, arg->pos, "strcmp() expects str arguments, got %s",
              sema_type_name(&type));
    }
  }

  return record(a, call,
                bi->result == SEMA_TYPE_STR ? sema_type_str(bi->result_size)
                                            : sema_type_int);
}

static sema_type analyze_var(analyzer *a, const node_t *var) {
  sema_symbol *symbol;

  if (strcmp(var->name, "args") == 0) {
    /* Resolved by the field-access rule; a bare `args` is not a value. */
    error(a, var->pos, "'args' can only be used as args->field");
    return record(a, var, sema_type_error);
  }

  symbol = sema_scope_lookup(a->scope, var->name);
  if (!symbol) {
    error(a, var->pos, "undefined variable '%s'", var->name);
    return record(a, var, sema_type_error);
  }

  if (symbol->kind == SEMA_SYMBOL_MAP) {
    error(a, var->pos, "map '%s' needs an index: %s[key]", var->name,
          var->name);
    return record(a, var, sema_type_error);
  }

  symbol->used = true;

  /* A variable whose initializer failed is already reported. */
  if (symbol->type.kind == SEMA_TYPE_ERROR)
    return record(a, var, sema_type_error);

  return record_borrowed(a, var, &symbol->type);
}

/* Symbol-owned types are copied into the table; the symbol keeps ownership. */
static sema_type record_borrowed(analyzer *a, const node_t *node,
                                 const sema_type *type) {
  sema_record_type(a->ctx, node, sema_type_copy(*type));
  return *type;
}

/* Checks the subscript shape and types it; shared by reads and aggregations. */
static bool check_map_key(analyzer *a, const node_t *ref, sema_map *map) {
  const node_t *key;
  sema_type key_type;

  if (!ref->map.args || ref->map.args->next) {
    error(a, ref->pos, "map '%s' takes exactly one key", ref->name);
    return false;
  }

  key = ref->map.args;
  analyze_expr(a, key);

  key_type = sema_type_of(a->ctx, key);
  if (key_type.kind != SEMA_TYPE_ERROR && key_type.kind != map->key.kind) {
    error(a, key->pos, "map '%s' key must be %s, got %s", ref->name,
          sema_type_name(&map->key), sema_type_name(&key_type));
    return false;
  }

  return true;
}

static sema_type analyze_map_ref(analyzer *a, const node_t *ref) {
  sema_map *map = sema_find_map(a->ctx, ref->name);

  if (!map) {
    error(a, ref->pos,
          "map '%s' is not declared; add \"map %s: int[int];\" at top level",
          ref->name, ref->name);
    return record(a, ref, sema_type_error);
  }

  if (!a->probe) {
    error(a, ref->pos, "map '%s' can only be read inside a probe", ref->name);
    return record(a, ref, sema_type_error);
  }

  map->used = true;

  if (map->aggregation == SEMA_AGG_HIST) {
    error(a, ref->pos,
          "map '%s' is a histogram; it is printed on exit and cannot be read "
          "as a value",
          ref->name);
    return record(a, ref, sema_type_error);
  }

  if (!check_map_key(a, ref, map))
    return record(a, ref, sema_type_error);

  return record_borrowed(a, ref, &map->value);
}

static void environment_error(analyzer *a, source_pos_t pos, const char *format,
                              ...) __attribute__((format(printf, 3, 4)));

static void environment_error(analyzer *a, source_pos_t pos, const char *format,
                              ...) {
  va_list arguments, copy;
  char message[512];
  int length;

  va_start(arguments, format);
  va_copy(copy, arguments);
  length = vsnprintf(NULL, 0, format, copy);
  va_end(copy);
  if (length < 0) {
    va_end(arguments);
    return;
  }
  if ((size_t)length >= sizeof(message))
    length = sizeof(message) - 1;
  vsnprintf(message, (size_t)length + 1, format, arguments);
  va_end(arguments);

  sema_report(a->ctx, SEMA_DIAG_ERROR, SEMA_DIAG_ENVIRONMENT, pos, "%s",
              message);
}

/* Resolves one field through the injected kernel type provider. */
static sema_type resolve_field(analyzer *a, const node_t *expr,
                               const char *container, const char *field,
                               bool is_tracepoint) {
  const kernel_types *types = a->ctx->kernel_types;
  kernel_field info = {0};
  sema_type type;
  int status;

  if (!types) {
    unsupported(a, expr->pos,
                "field typing needs a kernel type provider (tracefs/BTF); "
                "none is configured");
    return record(a, expr, sema_type_error);
  }

  if (is_tracepoint)
    status = types->tracepoint_field(types->priv, container, field, &info);
  else
    status = types->struct_field(types->priv, container, field, &info);

  if (status == -1) {
    environment_error(a, expr->pos, "cannot read kernel type info for '%s'",
                      container);
    return record(a, expr, sema_type_error);
  }

  if (status != 0) {
    error(a, expr->pos, "'%s' has no field named '%s'", container, field);
    return record(a, expr, sema_type_error);
  }

  if (info.kind == KERNEL_FIELD_UNSUPPORTED) {
    unsupported(a, expr->pos, "field '%s' of '%s' has unsupported type '%s'",
                field, container, info.c_type ? info.c_type : "unknown");
    free(info.c_type);
    return record(a, expr, sema_type_error);
  }

  type = sema_type_from_kernel_field(&info);
  free(info.c_type);
  return record(a, expr, type);
}

static sema_type analyze_access(analyzer *a, const node_t *expr) {
  const node_t *left = expr->expr.left;
  const node_t *field = expr->expr.right;

  if (field->type != NODE_VAR) {
    error(a, expr->pos, "a field name must follow '->'");
    return record(a, expr, sema_type_error);
  }

  if (left->type == NODE_VAR && strcmp(left->name, "args") == 0) {
    if (probe_kind_of(a->probe) != PROBE_KIND_TRACEPOINT) {
      error(a, expr->pos, "args->%s is only available in a tracepoint probe",
            field->name);
      return record(a, expr, sema_type_error);
    }

    return resolve_field(a, expr, a->probe->probe.name, field->name, true);
  }

  {
    sema_type base = analyze_expr(a, left);

    if (base.kind == SEMA_TYPE_ERROR)
      return record(a, expr, sema_type_error);

    if (base.kind != SEMA_TYPE_PTR) {
      error(a, left->pos,
            "'->' needs args or a pointer declared with a cast, got %s",
            sema_type_name(&base));
      return record(a, expr, sema_type_error);
    }

    return resolve_field(a, expr, base.pointee, field->name, false);
  }
}

static bool is_comparison(int opcode) {
  return opcode == OP_EQ || opcode == OP_LT || opcode == OP_LE ||
         opcode == OP_GT || opcode == OP_GE;
}

/* Returns a compile-time int value when an expression has no runtime input. */
static bool static_int_value(const node_t *node, int64_t *value) {
  int64_t left, right;

  if (!node)
    return false;
  if (node->type == NODE_INT) {
    *value = node->integer;
    return true;
  }
  if (node->type != NODE_EXPR)
    return false;

  if (node->expr.opcode == OP_NEG) {
    if (!static_int_value(node->expr.right, &right) || right == INT64_MIN)
      return false;
    *value = -right;
    return true;
  }

  if (!static_int_value(node->expr.left, &left) ||
      !static_int_value(node->expr.right, &right))
    return false;

  switch (node->expr.opcode) {
  case OP_ADD:
    return !__builtin_add_overflow(left, right, value);
  case OP_SUB:
    return !__builtin_sub_overflow(left, right, value);
  case OP_MUL:
    return !__builtin_mul_overflow(left, right, value);
  case OP_DIV:
    if (right == 0 || (left == INT64_MIN && right == -1))
      return false;
    *value = left / right;
    return true;
  case OP_MOD:
    if (right == 0 || (left == INT64_MIN && right == -1))
      return false;
    *value = left % right;
    return true;
  case OP_OR:
    *value = left | right;
    return true;
  case OP_AND:
    *value = left & right;
    return true;
  case OP_XOR:
    *value = left ^ right;
    return true;
  case OP_LSH:
    if (right < 0 || right >= 64)
      return false;
    *value = (int64_t)((uint64_t)left << right);
    return true;
  case OP_RSH: {
    uint64_t shifted;

    if (right < 0 || right >= 64)
      return false;
    shifted = (uint64_t)left >> right;
    if (left < 0 && right > 0)
      shifted |= UINT64_MAX << (64 - right);
    *value = (int64_t)shifted;
    return true;
  }
  default:
    return false;
  }
}

static sema_type analyze_method(analyzer *a, const node_t *expr) {
  const node_t *map_node = expr->expr.left;
  const node_t *method = expr->expr.right;
  sema_map_aggregation aggregation;
  sema_map *map;

  if (map_node->type != NODE_MAP || method->type != NODE_CALL) {
    error(a, expr->pos, "invalid map method call");
    return record(a, expr, sema_type_error);
  }

  map = sema_find_map(a->ctx, map_node->name);
  if (!map) {
    error(a, map_node->pos, "map '%s' is not declared", map_node->name);
    return record(a, expr, sema_type_error);
  }

  if (method->call.args) {
    error(a, method->pos, "map method '%s' takes no arguments", method->name);
    return record(a, expr, sema_type_error);
  }

  if (strcmp(method->name, "count") != 0 && strcmp(method->name, "hist") != 0) {
    error(a, method->pos, "unknown map method '%s' (supported: count, hist)",
          method->name);
    return record(a, expr, sema_type_error);
  }

  aggregation =
      strcmp(method->name, "hist") == 0 ? SEMA_AGG_HIST : SEMA_AGG_COUNT;

  if (map->aggregation != SEMA_AGG_NONE && map->aggregation != aggregation) {
    error(a, method->pos,
          "map '%s' already uses %s(); one map cannot mix aggregations",
          map->name, map->aggregation == SEMA_AGG_HIST ? "hist" : "count");
    return record(a, expr, sema_type_error);
  }

  if (map->value.kind != SEMA_TYPE_INT) {
    error(a, expr->pos,
          "map '%s' has %s values; '%s()' needs int values, use an explicit "
          "assignment instead",
          map->name, sema_type_name(&map->value), method->name);
    return record(a, expr, sema_type_error);
  }

  if (aggregation == SEMA_AGG_HIST && map->key.kind != SEMA_TYPE_INT) {
    error(a, expr->pos, "hist() needs an int key, map '%s' uses %s", map->name,
          sema_type_name(&map->key));
    return record(a, expr, sema_type_error);
  }

  map->used = true;
  check_map_key(a, map_node, map);
  map->aggregation = aggregation;
  /*
   * The kernel's count is a read-modify-write on the map value. Give every
   * CPU its own slot so two CPUs never write the same memory; user space sums
   * the slots on exit.
   */
  map->percpu = true;
  return record(a, expr, sema_type_void);
}

static sema_type analyze_binary(analyzer *a, const node_t *expr) {
  sema_type left, right;
  int opcode = expr->expr.opcode;

  if (opcode == OP_NEG) {
    right = analyze_expr(a, expr->expr.right);
    if (right.kind != SEMA_TYPE_INT && right.kind != SEMA_TYPE_ERROR) {
      error(a, expr->pos, "unary '-' needs an int operand, got %s",
            sema_type_name(&right));
      return record(a, expr, sema_type_error);
    }
    return record(a, expr, sema_type_int);
  }

  if (opcode == OP_ACCESS)
    return analyze_access(a, expr);

  if (opcode == OP_METHOD)
    return analyze_method(a, expr);

  left = analyze_expr(a, expr->expr.left);
  right = analyze_expr(a, expr->expr.right);

  if (left.kind == SEMA_TYPE_ERROR || right.kind == SEMA_TYPE_ERROR)
    return record(a, expr, sema_type_error);

  if (is_comparison(opcode)) {
    if (left.kind != right.kind) {
      error(a, expr->pos, "cannot compare %s with %s", sema_type_name(&left),
            sema_type_name(&right));
      return record(a, expr, sema_type_error);
    }

    if (left.kind != SEMA_TYPE_INT && opcode != OP_EQ) {
      error(a, expr->pos,
            "ordering comparison needs int operands, got %s (use strcmp() for "
            "strings)",
            sema_type_name(&left));
      return record(a, expr, sema_type_error);
    }

    return record(a, expr, sema_type_int);
  }

  if (left.kind != SEMA_TYPE_INT || right.kind != SEMA_TYPE_INT) {
    error(a, expr->pos, "arithmetic needs int operands, got %s and %s",
          sema_type_name(&left), sema_type_name(&right));
    return record(a, expr, sema_type_error);
  }

  if (opcode == OP_DIV && expr->expr.right->type == NODE_INT &&
      expr->expr.right->integer == 0) {
    error(a, expr->expr.right->pos, "division by zero");
    return record(a, expr, sema_type_error);
  }

  return record(a, expr, sema_type_int);
}

static sema_type analyze_cast(analyzer *a, const node_t *cast) {
  const char *value = cast->cast.value;

  if (probe_kind_of(a->probe) != PROBE_KIND_KPROBE) {
    error(a, cast->pos, "a cast is only available in a kprobe");
    return record(a, cast, sema_type_error);
  }

  if (strncmp(value, "arg", 3) != 0 || !isdigit((unsigned char)value[3]) ||
      value[4] != '\0') {
    error(a, cast->pos, "a cast source must be arg0..arg9, got '%s'", value);
    return record(a, cast, sema_type_error);
  }

  return record(a, cast, sema_type_ptr(cast->cast.name));
}

static sema_type analyze_expr(analyzer *a, const node_t *node) {
  if (!node)
    return sema_type_error;

  switch (node->type) {
  case NODE_INT:
    return record(a, node, sema_type_int);
  case NODE_STR:
    if (strlen(node->name) + 1 > SEMA_MAX_STRING) {
      error(a, node->pos, "string literal exceeds %d bytes", SEMA_MAX_STRING);
      return record(a, node, sema_type_error);
    }
    return record(a, node, sema_type_str(strlen(node->name) + 1));
  case NODE_VAR:
    return analyze_var(a, node);
  case NODE_MAP:
    return analyze_map_ref(a, node);
  case NODE_CALL:
    return analyze_call(a, node);
  case NODE_EXPR:
    return analyze_binary(a, node);
  case NODE_CAST:
    return analyze_cast(a, node);
  case NODE_REC:
    unsupported(a, node->pos, "record expressions are not implemented yet");
    return record(a, node, sema_type_error);
  default:
    error(a, node->pos, "this construct is not an expression");
    return record(a, node, sema_type_error);
  }
}

/* Statements */

static void analyze_statement(analyzer *a, const node_t *stmt);

static void analyze_declaration(analyzer *a, const node_t *decl) {
  const node_t *target = decl->dec.var;
  sema_type value = analyze_expr(a, decl->dec.expr);
  sema_symbol *symbol;

  /*
   * `:=` introduces a name; a map already got its name from the top-level
   * `map` declaration, so there is nothing left to declare. Storing into it is
   * an assignment.
   */
  if (target->type == NODE_MAP) {
    error(a, target->pos,
          "map '%s' is already declared at top level; use '=' to store a value",
          target->name);
    return;
  }

  if (target->type != NODE_VAR) {
    error(a, target->pos, "a declaration target must be a variable");
    return;
  }

  if (sema_scope_lookup_local(a->scope, target->name)) {
    error(a, target->pos, "'%s' is already defined in this probe",
          target->name);
    return;
  }

  if (sema_find_map(a->ctx, target->name)) {
    error(a, target->pos, "'%s' is a declared map and cannot be a variable",
          target->name);
    return;
  }

  if (value.kind == SEMA_TYPE_VOID) {
    error(a, decl->dec.expr->pos, "this call has no value to assign");
    value = sema_type_error;
  }

  /*
   * A failed initializer still introduces the name with an error type, so the
   * references that follow do not each report a second "undefined variable".
   */
  symbol = sema_scope_declare(a->scope, target->name, SEMA_SYMBOL_VAR, value,
                              target->pos);
  (void)symbol;
}

static void analyze_assignment(analyzer *a, const node_t *assign) {
  const node_t *target = assign->assign.lval;
  sema_type value = analyze_expr(a, assign->assign.expr);

  if (target->type == NODE_MAP) {
    sema_map *map = sema_find_map(a->ctx, target->name);

    /* Checked before the read so the message names the real problem. */
    if (map && map->aggregation != SEMA_AGG_NONE) {
      error(a, target->pos,
            "map '%s' is filled by an aggregation and cannot be assigned",
            map->name);
      return;
    }

    analyze_map_ref(a, target);
    if (!map)
      return;

    if (value.kind != SEMA_TYPE_ERROR && value.kind != map->value.kind) {
      error(a, assign->assign.expr->pos,
            "map '%s' holds %s values, cannot store %s", map->name,
            sema_type_name(&map->value), sema_type_name(&value));
    }
    return;
  }

  if (target->type == NODE_VAR) {
    sema_symbol *symbol = sema_scope_lookup_local(a->scope, target->name);

    if (!symbol) {
      if (sema_find_map(a->ctx, target->name)) {
        error(a, target->pos, "map '%s' needs an index: %s[key] = value",
              target->name, target->name);
      } else {
        error(a, target->pos,
              "'%s' is not defined; use := to declare it before assigning",
              target->name);
      }
      return;
    }

    if (value.kind != SEMA_TYPE_ERROR && value.kind != symbol->type.kind) {
      error(a, assign->assign.expr->pos, "cannot assign %s to '%s' of type %s",
            sema_type_name(&value), target->name,
            sema_type_name(&symbol->type));
    }
    return;
  }

  error(a, target->pos, "an assignment target must be a variable or map");
}

/*
 * A `for` loop binds its variable to an int range. Scopes are flat, so the name
 * stays bound after the loop, exactly like a variable declared with `:=`; a
 * second loop may reuse it, and rebinding is allowed as long as the type stays
 * int, because every reference to one name shares one frame slot.
 *
 * `for (kv : map)` parses but does not compile: iterating a map needs
 * bpf_for_each_map_elem, and that helper takes a callback, that is, a second
 * BPF function described by BTF func_info. The backend emits a single function
 * per probe and carries no BTF, so the form is rejected here instead of failing
 * the verifier later.
 */
static void analyze_for(analyzer *a, const node_t *stmt) {
  const node_t *var = stmt->for_loop.var;
  const node_t *item;
  sema_symbol *existing;
  sema_type start, end;
  size_t i;

  if (stmt->for_loop.iterable) {
    unsupported(
        a, stmt->pos,
        "for over a map needs bpf_for_each_map_elem and a BTF callback; "
        "only a range is supported: for (%s : start..end)",
        var->name);
    return;
  }

  if (a->loop_depth >= SEMA_MAX_LOOP_NESTING) {
    error(a, stmt->pos, "for loops nest at most %d deep",
          SEMA_MAX_LOOP_NESTING);
    return;
  }

  for (i = 0; i < a->loop_depth; i++) {
    if (strcmp(a->loop_vars[i], var->name) == 0) {
      error(a, var->pos, "'%s' is already the variable of an enclosing loop",
            var->name);
      return;
    }
  }

  start = analyze_expr(a, stmt->for_loop.start);
  if (start.kind != SEMA_TYPE_INT && start.kind != SEMA_TYPE_ERROR)
    error(a, stmt->for_loop.start->pos, "for range start must be int, got %s",
          sema_type_name(&start));

  end = analyze_expr(a, stmt->for_loop.end);
  if (end.kind != SEMA_TYPE_INT && end.kind != SEMA_TYPE_ERROR)
    error(a, stmt->for_loop.end->pos, "for range end must be int, got %s",
          sema_type_name(&end));

  {
    int64_t first, last;

    if (start.kind == SEMA_TYPE_INT && end.kind == SEMA_TYPE_INT) {
      if (!static_int_value(stmt->for_loop.start, &first) ||
          !static_int_value(stmt->for_loop.end, &last)) {
        unsupported(a, stmt->pos,
                    "for range bounds must be integer constants; dynamic "
                    "bounds are not verifier-safe in this backend");
        return;
      }

      if (last > first) {
        uint64_t trip_count = (uint64_t)last - (uint64_t)first;

        if (trip_count > SEMA_FOR_TRIP_WARNING)
          sema_report(a->ctx, SEMA_DIAG_WARNING, SEMA_DIAG_SCRIPT, stmt->pos,
                      "for loop runs %" PRIu64 " times; the verifier walks "
                      "every iteration, so keep the count small",
                      trip_count);
      }
    }
  }

  if (sema_find_map(a->ctx, var->name)) {
    error(a, var->pos, "'%s' is a declared map and cannot be a variable",
          var->name);
    return;
  }

  existing = sema_scope_lookup_local(a->scope, var->name);
  if (existing && existing->type.kind != SEMA_TYPE_INT) {
    error(a, var->pos, "'%s' is already %s; a for variable must be int",
          var->name, sema_type_name(&existing->type));
    return;
  }

  if (!existing)
    sema_scope_declare(a->scope, var->name, SEMA_SYMBOL_VAR, sema_type_int,
                       var->pos);

  (void)record_borrowed(a, var, &sema_type_int);

  a->loop_vars[a->loop_depth++] = var->name;

  LIST_FOR_EACH(item, stmt->for_loop.stmts) {
    analyze_statement(a, item);
  }

  a->loop_depth--;
}

static void analyze_statement(analyzer *a, const node_t *stmt) {
  const node_t *item;
  sema_type type;

  switch (stmt->type) {
  case NODE_DEC:
    analyze_declaration(a, stmt);
    break;
  case NODE_ASSIGN:
    analyze_assignment(a, stmt);
    break;
  case NODE_IF:
    type = analyze_expr(a, stmt->iff.cond);
    if (type.kind != SEMA_TYPE_INT && type.kind != SEMA_TYPE_ERROR)
      error(a, stmt->iff.cond->pos, "if condition must be int, got %s",
            sema_type_name(&type));

    LIST_FOR_EACH(item, stmt->iff.then) {
      analyze_statement(a, item);
    }
    LIST_FOR_EACH(item, stmt->iff.els) {
      analyze_statement(a, item);
    }
    break;
  case NODE_UNROLL:
    if (stmt->unroll.count == 0 || stmt->unroll.count > SEMA_MAX_UNROLL)
      error(a, stmt->pos, "unroll count must be between 1 and %d",
            SEMA_MAX_UNROLL);

    LIST_FOR_EACH(item, stmt->unroll.stmts) {
      analyze_statement(a, item);
    }
    break;
  case NODE_FOR:
    analyze_for(a, stmt);
    break;
  case NODE_EXPR:
    if (stmt->expr.opcode == OP_METHOD) {
      analyze_expr(a, stmt);
      break;
    }
    /* fall through: other expressions are allowed only for their value */
  default:
    type = analyze_expr(a, stmt);
    if (type.kind != SEMA_TYPE_VOID && type.kind != SEMA_TYPE_ERROR)
      sema_report(a->ctx, SEMA_DIAG_WARNING, SEMA_DIAG_SCRIPT, stmt->pos,
                  "expression result is discarded");
    break;
  }
}

/* Map declarations */

static bool resolve_type_name(analyzer *a, const char *name, source_pos_t pos,
                              sema_type *out) {
  if (strcmp(name, "int") == 0) {
    *out = sema_type_int;
    return true;
  }

  if (strcmp(name, "str") == 0) {
    *out = sema_type_str(SEMA_STR_DEFAULT);
    return true;
  }

  error(a, pos, "unknown type '%s' (supported: int, str)", name);
  *out = sema_type_error;
  return false;
}

/*
 * The declaration's kind names one of four kernel map types: the storage
 * (hash or array) and whether every CPU gets its own value slot.
 */
static bool resolve_map_kind(analyzer *a, const char *name, source_pos_t pos,
                             sema_map *map) {
  if (strcmp(name, "hash") == 0) {
    map->kind = SEMA_MAP_HASH;
  } else if (strcmp(name, "array") == 0) {
    map->kind = SEMA_MAP_ARRAY;
  } else if (strcmp(name, "percpu_hash") == 0) {
    map->kind = SEMA_MAP_HASH;
    map->percpu = true;
  } else if (strcmp(name, "percpu_array") == 0) {
    map->kind = SEMA_MAP_ARRAY;
    map->percpu = true;
  } else {
    error(a, pos,
          "unknown map kind '%s' (supported: hash, array, percpu_hash, "
          "percpu_array)",
          name);
    return false;
  }

  return true;
}

static void analyze_map_declaration(analyzer *a, const node_t *decl) {
  sema_map *map;
  source_pos_t pos = decl->map_decl.pos;

  if (sema_find_map(a->ctx, decl->name)) {
    error(a, pos, "map '%s' is declared more than once", decl->name);
    return;
  }

  map = xcalloc(1, sizeof(*map));
  map->name = string_duplicate(decl->name);
  map->pos = pos;

  if (!resolve_map_kind(a, decl->map_decl.kind, pos, map)) {
    free(map->name);
    free(map);
    return;
  }

  resolve_type_name(a, decl->map_decl.key_type, pos, &map->key);
  resolve_type_name(a, decl->map_decl.value_type, pos, &map->value);

  if (map->value.size > SEMA_MAX_MAP_VALUE) {
    error(a, pos, "map '%s' value size %zu exceeds %d bytes", decl->name,
          map->value.size, SEMA_MAX_MAP_VALUE);
    map->value = sema_type_error;
  }

  if (map->kind == SEMA_MAP_ARRAY && map->key.kind == SEMA_TYPE_STR) {
    error(a, pos, "an array map needs an int key");
    map->key = sema_type_error;
  }

  /*
   * A per-CPU map holds one value per CPU, so reading a string back would
   * mean picking a CPU's copy; only integers have an unambiguous sum.
   */
  if (map->percpu && map->value.kind == SEMA_TYPE_STR) {
    error(a, pos, "a per-CPU map needs an int value, not str");
    map->value = sema_type_error;
  }

  sema_add_map(a->ctx, map);
  sema_scope_declare(a->ctx->global, decl->name, SEMA_SYMBOL_MAP, sema_type_int,
                     pos);
  a->ctx->global->symbols[a->ctx->global->count - 1].map = map;
}

/*
 * Conservative stack estimate for one probe. Local variables are summed as if
 * they were all live at once, which over-counts but never under-counts. The
 * records created inside this probe are included because out() stages fields
 * on the eBPF stack before the perf call.
 */
static void check_stack_budget(analyzer *a, const node_t *probe,
                               size_t first_record) {
  size_t used = 0;
  size_t i;

  for (i = 0; i < a->scope->count; i++) {
    if (a->scope->symbols[i].kind != SEMA_SYMBOL_VAR)
      continue;

    used += record_storage_size(a->scope->symbols[i].type);
  }

  for (i = first_record; i < a->ctx->record_count; i++)
    used += a->ctx->records[i].size;

  if (used > SEMA_STACK_BUDGET)
    sema_report(a->ctx, SEMA_DIAG_ERROR, SEMA_DIAG_SCRIPT, probe->pos,
                "probe '%s' needs about %zu bytes of eBPF stack, limit is %d",
                probe->probe.name, used, SEMA_STACK_BUDGET);
}

/* Program */

size_t sema_analyze(sema_ctx *ctx, node_t *program) {
  analyzer a = {.ctx = ctx};
  node_t *item;

  /* Declarations first: probes may reference maps declared after them. */
  LIST_FOR_EACH(item, program) {
    if (item->type == NODE_MAP_DECL)
      analyze_map_declaration(&a, item);
  }

  LIST_FOR_EACH(item, program) {
    if (item->type == NODE_MAP_DECL)
      continue;

    if (item->type != NODE_PROBE && item->type != NODE_KPROBE &&
        item->type != NODE_TEST) {
      error(&a, item->pos,
            "only probes and map declarations are allowed at "
            "top level");
      continue;
    }

    a.probe = item;
    a.scope = sema_add_scope(ctx);

    {
      node_t *stmt;
      size_t first_record = ctx->record_count;

      LIST_FOR_EACH(stmt, item->probe.stmts) {
        analyze_statement(&a, stmt);
      }

      check_stack_budget(&a, item, first_record);
    }
  }

  {
    size_t i;
    for (i = 0; i < ctx->map_count; i++) {
      if (!ctx->maps[i]->used)
        sema_report(ctx, SEMA_DIAG_WARNING, SEMA_DIAG_SCRIPT, ctx->maps[i]->pos,
                    "map '%s' is declared but never used", ctx->maps[i]->name);
    }
  }

  return ctx->error_count;
}
