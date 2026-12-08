#ifndef BSCRIPT_SEMANTIC_H
#define BSCRIPT_SEMANTIC_H

#include "ast.h"
#include "bpf_program.h"

extern void get_annot(node_t *n, ebpf_t *e);
extern void loc_assign(node_t *n, ebpf_t *e);
extern void sema(node_t *n, ebpf_t *e);
#endif
