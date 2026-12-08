#include <linux/btf.h>
#include <stdlib.h>
#include <string.h>

#include "kernel.h"
#include "kernel_types.h"
#include "text.h"

/*
 * BTF-backed struct field lookup. Kept in its own translation unit so tests
 * can link the tracefs parser without the kernel BTF reader.
 */

/* Walks typedefs, qualifiers and pointers down to a concrete type. */
static const struct btf_type *btf_unwrap(const btf_t *btf,
                                         const struct btf_type *type) {
  int guard = 0;

  while (type && guard++ < 32) {
    switch (btf_kind(type)) {
    case BTF_KIND_TYPEDEF:
    case BTF_KIND_VOLATILE:
    case BTF_KIND_CONST:
    case BTF_KIND_RESTRICT:
      type = btf__type_by_id(btf, type->type);
      break;
    default:
      return type;
    }
  }

  return type;
}

static int system_struct_field(void *priv, const char *struct_name,
                               const char *field, kernel_field *out) {
  btf_t *btf;
  const struct btf_type *type;
  const struct btf_member *member;
  int struct_id;
  size_t i;

  (void)priv;

  btf = btf_load_vmlinux();
  if (!btf)
    return -1;

  struct_id = btf__find_by_name_kind(btf, struct_name, BTF_KIND_STRUCT);
  if (struct_id < 0)
    return -1;

  type = btf__type_by_id(btf, struct_id);
  if (!type)
    return -1;

  member = btf_members(type);

  for (i = 0; i < btf_vlen(type); i++, member++) {
    const char *name = btf__name_by_offset(btf, member->name_off);
    const struct btf_type *member_type;
    const char *type_name;
    size_t bit_offset;

    if (!name || strcmp(name, field) != 0)
      continue;

    bit_offset = BTF_INFO_KFLAG(type->info)
                     ? BTF_MEMBER_BIT_OFFSET(member->offset)
                     : member->offset;

    out->offset = bit_offset / 8;
    out->c_type = NULL;

    member_type = btf_unwrap(btf, btf__type_by_id(btf, member->type));
    if (!member_type)
      return -2;

    type_name = btf__name_by_offset(btf, member_type->name_off);

    switch (btf_kind(member_type)) {
    case BTF_KIND_INT:
      out->kind = KERNEL_FIELD_INT;
      out->size = member_type->size;
      out->is_signed =
          (BTF_INT_ENCODING(member_type->type) & BTF_INT_SIGNED) != 0;
      break;
    case BTF_KIND_ARRAY: {
      const struct btf_array *array = btf_array(member_type);
      const struct btf_type *elem =
          btf_unwrap(btf, btf__type_by_id(btf, array->type));

      if (elem && btf_kind(elem) == BTF_KIND_INT && elem->size == 1) {
        out->kind = KERNEL_FIELD_STR;
        out->string_storage = KERNEL_STRING_INLINE;
        out->size = array->nelems < KERNEL_STRING_MAX ? array->nelems
                                                      : KERNEL_STRING_MAX;
      } else {
        out->kind = KERNEL_FIELD_UNSUPPORTED;
      }
      break;
    }
    case BTF_KIND_PTR: {
      const struct btf_type *target =
          btf_unwrap(btf, btf__type_by_id(btf, member_type->type));

      if (target && btf_kind(target) == BTF_KIND_INT && target->size == 1) {
        /*
         * `char *`: the field holds an address, so `size` is the buffer the
         * bytes are read into. It must not come from the BTF type: for a
         * pointer the shared union member holds the pointee type id, not a
         * width.
         */
        out->kind = KERNEL_FIELD_STR;
        out->string_storage = KERNEL_STRING_POINTER;
        out->size = KERNEL_STRING_MAX;
      } else {
        out->kind = KERNEL_FIELD_UNSUPPORTED;
      }
      break;
    }
    default:
      out->kind = KERNEL_FIELD_UNSUPPORTED;
      break;
    }

    if (type_name)
      out->c_type = string_duplicate(type_name);

    return 0;
  }

  return -2;
}

static const kernel_types system_types = {
    .priv = NULL,
    .tracepoint_field = kernel_types_tracepoint_field,
    .struct_field = system_struct_field,
    .destroy = NULL,
};

const kernel_types *kernel_types_system(void) {
  return &system_types;
}
