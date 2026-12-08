#ifndef BSCRIPT_SEMA_INTERNAL_H
#define BSCRIPT_SEMA_INTERNAL_H

#include "sema.h"

/*
 * Internal interface between sema.c (context, storage, diagnostics) and
 * sema_check.c (the AST walk). Not part of the public API: later stages use
 * sema.h only.
 */

sema_symbol *sema_scope_declare(sema_scope *scope, const char *name,
                                sema_symbol_kind kind, sema_type type,
                                source_pos_t pos);
void sema_record_type(sema_ctx *ctx, const node_t *node, sema_type type);
sema_map *sema_add_map(sema_ctx *ctx, sema_map *map);
sema_scope *sema_add_scope(sema_ctx *ctx);

void sema_report(sema_ctx *ctx, sema_diag_severity severity,
                 sema_diag_category category, source_pos_t pos,
                 const char *format, ...) __attribute__((format(printf, 5, 6)));

sema_type sema_type_copy(sema_type type);
sema_type sema_type_str(size_t size);
sema_type sema_type_ptr(const char *pointee);

#endif
