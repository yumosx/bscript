#ifndef BSCRIPT_KERNEL_TYPES_H
#define BSCRIPT_KERNEL_TYPES_H

#include <stdbool.h>
#include <stddef.h>

#include "sema.h"

/*
 * Kernel type information used by semantic analysis.
 *
 * The interface is injectable: production uses tracefs and vmlinux BTF through
 * kernel_types_system(), tests install a table-driven fake. Nothing here loads
 * or attaches an eBPF program.
 */

typedef enum kernel_field_kind {
  KERNEL_FIELD_INT,
  KERNEL_FIELD_STR,
  KERNEL_FIELD_UNSUPPORTED,
} kernel_field_kind;

/*
 * Bytes reserved for a string field. A `char name[N]` field carries its own
 * length; a `char *name` field only carries a pointer, so the readable extent
 * is unknown and the reader gets this buffer instead. It matches the `str`
 * map type used for script values, which keeps a field-to-map copy exact.
 */
#define KERNEL_STRING_MAX 64

/*
 * How a string field is stored. `char comm[16]` is inline: the field address
 * is the data. `const char *filename` is a pointer: the address must be read
 * first and the bytes fetched with probe_read_str.
 */
typedef enum kernel_string_storage {
  KERNEL_STRING_NONE = 0,
  KERNEL_STRING_INLINE,
  KERNEL_STRING_POINTER,
} kernel_string_storage;

typedef struct kernel_field {
  kernel_field_kind kind;
  size_t offset; /* byte offset within the trace record or struct */
  size_t size;   /* field width in bytes */
  bool is_signed;
  kernel_string_storage string_storage;
  char *c_type; /* declared type text, owned; may be NULL */
} kernel_field;

typedef struct kernel_types {
  void *priv;

  /*
   * Looks up `field` of tracepoint `category/event`, for example
   * "syscalls/sys_enter_open" and "filename". Returns 0 on success, -1 when
   * the tracepoint does not exist, -2 when the field does not exist.
   */
  int (*tracepoint_field)(void *priv, const char *event, const char *field,
                          kernel_field *out);

  /*
   * Looks up `field` of struct `struct_name` in BTF. Same return convention.
   */
  int (*struct_field)(void *priv, const char *struct_name, const char *field,
                      kernel_field *out);

  /* Releases private data. The kernel_types struct itself is caller-owned. */
  void (*destroy)(void *priv);
} kernel_types;

/* Installs the provider used by sema_analyze(); NULL disables field typing. */
void sema_set_kernel_types(sema_ctx *ctx, const kernel_types *types);

/* Production provider backed by tracefs and vmlinux BTF. */
const kernel_types *kernel_types_system(void);

/* tracefs half of the production provider; the BTF half links against it. */
int kernel_types_tracepoint_field(void *priv, const char *event,
                                  const char *field, kernel_field *out);

/* Parses tracefs `format` text; exposed for offline tests. */
int kernel_types_parse_format(const char *format, const char *field,
                              kernel_field *out);

/* Maps a kernel field onto a semantic type. */
sema_type sema_type_from_kernel_field(const kernel_field *field);

#endif
