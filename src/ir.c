#include "ir.h"

#include <stdlib.h>
#include <string.h>

#include "log.h"
#include "memory.h"

/*
 * IR construction shared by lowering and the later stages.
 */

ir_program *ir_program_create(const node_t *probe) {
  ir_program *prog = xcalloc(1, sizeof(*prog));

  prog->probe = probe;
  prog->next_label = 1;
  return prog;
}

void ir_program_destroy(ir_program *prog) {
  size_t i;

  if (!prog)
    return;

  for (i = 0; i < prog->value_count; i++)
    free(prog->values[i]);
  free(prog->values);

  for (i = 0; i < prog->map_count; i++)
    free(prog->maps[i]);
  free(prog->maps);

  free(prog->insns);
  free(prog);
}

ir_value *ir_new_value(ir_program *prog, sema_type type, const node_t *origin) {
  ir_value *value = xcalloc(1, sizeof(*value));

  value->type = type;
  value->origin = origin;
  value->def_index = -1;
  value->last_use = -1;

  prog->values =
      xreallocarray(prog->values, prog->value_count + 1, sizeof(*prog->values));
  prog->values[prog->value_count++] = value;
  return value;
}

ir_value *ir_new_imm(ir_program *prog, int32_t imm) {
  ir_value *value = ir_new_value(prog, sema_type_int, NULL);

  value->loc_kind = IR_LOC_IMM;
  value->imm = imm;
  return value;
}

ir_insn *ir_emit(ir_program *prog, ir_op op, source_pos_t pos) {
  ir_insn *insn;

  prog->insns =
      xreallocarray(prog->insns, prog->count + 1, sizeof(*prog->insns));
  insn = &prog->insns[prog->count++];
  memset(insn, 0, sizeof(*insn));

  insn->op = op;
  insn->pos = pos;
  return insn;
}

/* Marks a read of `value` at the current instruction. */
void ir_use(ir_program *prog, ir_value *value) {
  if (!value)
    return;

  value->last_use = (int)prog->count - 1;
}

void ir_define(ir_program *prog, ir_value *value) {
  if (!value)
    return;

  value->def_index = (int)prog->count - 1;
}

ir_map *ir_program_map(ir_program *prog, const sema_map *decl) {
  size_t i;

  for (i = 0; i < prog->map_count; i++) {
    if (prog->maps[i]->decl == decl)
      return prog->maps[i];
  }

  {
    ir_map *map = xcalloc(1, sizeof(*map));

    map->decl = decl;
    map->fd = -1;

    prog->maps =
        xreallocarray(prog->maps, prog->map_count + 1, sizeof(*prog->maps));
    prog->maps[prog->map_count++] = map;
    return map;
  }
}

int ir_new_label(ir_program *prog) {
  return prog->next_label++;
}
