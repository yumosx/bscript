#ifndef BSCRIPT_KERNEL_H
#define BSCRIPT_KERNEL_H

#include <linux/btf.h>
#include <linux/perf_event.h>
#include <poll.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

#include "ast.h"
#include "bpf_program.h"

#define BTF_MAX_NR_TYPES 0x7fffffffU
#define BTF_MAX_STR_OFFSET 0x7fffffffU

typedef struct btf_t {
  void *raw_data;
  void *raw_data_swapped;
  __u32 raw_size;
  bool swapped_endian;
  struct btf_header *hdr;
  void *types_data;
  size_t types_data_cap;
  __u32 *type_offs;
  size_t type_offs_cap;
  __u32 nr_types;
  struct btf_t *base_btf;
  int start_id;
  int start_str_off;
  void *strs_data;
  bool strs_deduped;
  bool owns_base;
  int fd;
  int ptr_sz;
} btf_t;

static inline __u16 btf_vlen(const struct btf_type *t) {
  return BTF_INFO_VLEN(t->info);
}

static inline __u16 btf_kind(const struct btf_type *t) {
  return BTF_INFO_KIND(t->info);
}

static inline struct btf_enum *btf_enum(const struct btf_type *t) {
  return (struct btf_enum *)(t + 1);
}

static inline struct btf_member *btf_members(const struct btf_type *t) {
  return (struct btf_member *)(t + 1);
}

static inline struct btf_param *btf_params(const struct btf_type *t) {
  return (struct btf_param *)(t + 1);
}

static inline struct btf_var_secinfo *
btf_var_secinfos(const struct btf_type *t) {
  return (struct btf_var_secinfo *)(t + 1);
}

static inline struct btf_array *btf_array(const struct btf_type *t) {
  return (struct btf_array *)(t + 1);
}

static inline struct btf_var *btf_var(const struct btf_type *t) {
  return (struct btf_var *)(t + 1);
}

static inline struct btf_enum64 *btf_enum64(const struct btf_type *t) {
  return (struct btf_enum64 *)(t + 1);
}

static inline struct btf_decl_tag *btf_decl_tag(const struct btf_type *t) {
  return (struct btf_decl_tag *)(t + 1);
}

/* The verifier log of the most recent program load; see bpf_sys.h. */
extern char bpf_log_buf[];

extern long perf_event_open(struct perf_event_attr *hw_event, pid_t pid,
                            int cpu, int group_fd, unsigned long flags);
extern int bpf_get_probe_id(const char *name);
extern int bpf_get_kprobe_id(char *name);
extern int bpf_probe_attach(ebpf_t *e, int id);
extern int attach_probe(ebpf_t *ctx, int id);
extern int bpf_kprobe_attach(ebpf_t *ctx, int id);
extern btf_t *btf_load_vmlinux();

/* Type inspection used by the semantic analysis kernel type provider. */
extern const struct btf_type *btf__type_by_id(const btf_t *btf, __u32 type_id);
extern const char *btf__name_by_offset(const btf_t *btf, __u32 offset);
extern __s32 btf__find_by_name_kind(const btf_t *btf, const char *type_name,
                                    __u32 kind);
#endif
