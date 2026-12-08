#include "kernel_types.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kernel.h"
#include "log.h"
#include "memory.h"
#include "text.h"
#include "tracefs.h"

/*
 * Kernel type providers for semantic analysis.
 *
 * Two pieces live here:
 *   1. tracefs `format` parsing, exposed separately as
 *      kernel_types_parse_format() so tests can feed text without a kernel.
 *   2. the production provider that reads tracefs and vmlinux BTF.
 */

sema_type sema_type_from_kernel_field(const kernel_field *field) {
  sema_type type = {.kind = SEMA_TYPE_INT,
                    .size = field->size,
                    .offset = field->offset,
                    .is_signed = field->is_signed,
                    .string_storage = field->string_storage};

  if (field->kind == KERNEL_FIELD_STR)
    type.kind = SEMA_TYPE_STR;

  return type;
}

void sema_set_kernel_types(sema_ctx *ctx, const kernel_types *types) {
  ctx->kernel_types = types;
}

/*
 * Classifies a C declaration from a tracefs format or BTF member. The field
 * name and any array brackets are already stripped, so `char comm` arrives as
 * `char ` and `const char * ` keeps its star.
 */
static kernel_field_kind classify_c_type(const char *c_type) {
  const char *p = c_type;
  bool is_char = false;

  while (*p == ' ')
    p++;

  if (strncmp(p, "const ", 6) == 0)
    p += 6;

  if (strncmp(p, "char", 4) == 0) {
    const char *after = p + 4;

    /* `char` must be a whole word, not the prefix of `char16_t`. */
    if (*after == ' ' || *after == '*' || *after == '\0' || *after == '[')
      is_char = true;
  }

  if (is_char)
    return KERNEL_FIELD_STR;

  if (strstr(c_type, "char *") || strstr(c_type, "char["))
    return KERNEL_FIELD_STR;

  if (strstr(c_type, "*"))
    return KERNEL_FIELD_UNSUPPORTED; /* arbitrary pointers are not scalars */

  if (strstr(c_type, "struct ") || strstr(c_type, "union "))
    return KERNEL_FIELD_UNSUPPORTED;

  return KERNEL_FIELD_INT;
}

/*
 * Parses one tracefs `format` body and reports the requested field.
 *
 * Lines look like:
 *   field:unsigned short common_type; offset:0; size:2; signed:0;
 *   field:const char * filename; offset:16; size:8; signed:1;
 *
 * `event` is unused beyond diagnostics; the caller supplies the text.
 * Returns 0 on success, -2 when the field is absent.
 */
int kernel_types_parse_format(const char *format, const char *field,
                              kernel_field *out) {
  char *copy = string_duplicate(format);
  char *save = NULL;
  char *line;
  int status = -2;

  for (line = strtok_r(copy, "\n", &save); line;
       line = strtok_r(NULL, "\n", &save)) {
    char *type_part, *offset_part, *size_part, *signed_part;
    char *name;
    char *decl;

    if (!strstr(line, "field:"))
      continue;

    /* Skip leading whitespace so `field:` is at the cursor. */
    type_part = line;
    while (*type_part == ' ' || *type_part == '\t')
      type_part++;

    if (strncmp(type_part, "field:", 6) != 0)
      continue;

    offset_part = strstr(line, "offset:");
    size_part = strstr(line, "size:");
    signed_part = strstr(line, "signed:");

    if (!offset_part || !size_part || !signed_part)
      continue;

    /* The declared name is the last word before the first semicolon. */
    decl = type_part + strlen("field:");
    {
      char *end = strchr(decl, ';');
      char *bracket;

      if (!end)
        continue;
      *end = '\0';

      bracket = strchr(decl, '[');
      if (bracket)
        *bracket = '\0';

      name = decl + strlen(decl);
      while (name > decl && (name[-1] == ' ' || name[-1] == '\t'))
        *--name = '\0';
      while (name > decl &&
             (isalnum((unsigned char)name[-1]) || name[-1] == '_'))
        name--;
    }

    if (strcmp(name, field) != 0)
      continue;

    out->offset = strtoul(offset_part + strlen("offset:"), NULL, 0);
    out->size = strtoul(size_part + strlen("size:"), NULL, 0);
    out->is_signed = strtoul(signed_part + strlen("signed:"), NULL, 0) != 0;

    /* Strip the field name so only the declared type remains. */
    {
      size_t decl_len = strlen(decl);
      size_t name_len = strlen(name);

      if (decl_len >= name_len)
        decl[decl_len - name_len] = '\0';
    }

    out->c_type = string_duplicate(decl);
    out->kind = classify_c_type(decl);

    if (out->kind == KERNEL_FIELD_STR) {
      /*
       * `char name[N]` is inline, `char *name` needs a probe_read_str. A
       * pointer field only holds an address, so `size` becomes the buffer the
       * bytes are read into, not the pointer width tracefs reports.
       */
      if (strchr(decl, '*')) {
        out->string_storage = KERNEL_STRING_POINTER;
        out->size = KERNEL_STRING_MAX;
      } else {
        out->string_storage = KERNEL_STRING_INLINE;
        if (out->size == 0 || out->size > KERNEL_STRING_MAX)
          out->size = KERNEL_STRING_MAX;
      }
    }

    status = 0;
    break;
  }

  free(copy);
  return status;
}

/* Production provider: tracefs half. The BTF half is in kernel_types_btf.c. */

static char *read_tracepoint_format(const char *event) {
  char *relative = NULL;
  char *content;

  if (asprintf(&relative, "events/%s/format", event) < 0)
    return NULL;

  content = tracefs_read(relative);
  free(relative);
  return content;
}

int kernel_types_tracepoint_field(void *priv, const char *event,
                                  const char *field, kernel_field *out) {
  char *format;
  int status;

  (void)priv;

  format = read_tracepoint_format(event);
  if (!format)
    return -1;

  status = kernel_types_parse_format(format, field, out);
  free(format);
  return status;
}
