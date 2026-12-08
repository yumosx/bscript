#ifndef BSCRIPT_SEMANTIC_H
#define BSCRIPT_SEMANTIC_H

#include <linux/bpf.h>
#include <stdio.h>

#include "ast.h"
#include "bpf_program.h"
#include "event_buffer.h"
#include "kernel.h"
#include "symbol_table.h"

extern void get_annot(node_t *n, ebpf_t *e);
extern void loc_assign(node_t *n, ebpf_t *e);
extern void sema(node_t *n, ebpf_t *e);
#endif
