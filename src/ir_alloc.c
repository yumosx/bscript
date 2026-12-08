#include <linux/bpf.h>
#include <stdlib.h>
#include <string.h>

#include "ir.h"
#include "log.h"

/*
 * Frame layout and linear-scan register allocation.
 *
 * Aggregates always live on the stack. Scalars get one of R6-R8 when their
 * live range allows it; R9 holds the probe context. Values whose range crosses
 * a helper call are never placed in R0-R5, which is the eBPF calling
 * convention rather than an optimisation choice.
 */

#define IR_MAX_STACK 512

static const uint8_t allocatable[] = {BPF_REG_6, BPF_REG_7, BPF_REG_8};
#define ALLOCATABLE_COUNT (sizeof(allocatable) / sizeof(allocatable[0]))

static bool is_call(ir_op op) {
  return op == IR_HELPER || op == IR_MAP_LOOKUP || op == IR_MAP_UPDATE ||
         op == IR_PROBE_READ || op == IR_EMIT;
}

static bool is_aggregate(const ir_value *v) {
  return v->type.kind == SEMA_TYPE_STR || v->type.kind == SEMA_TYPE_REC;
}

static bool is_scalar_candidate(const ir_value *v) {
  /* Immediates live in the instruction stream, not in storage. */
  if (v->loc_kind == IR_LOC_IMM)
    return false;

  /* Record fields live in the shared staging area, never in registers. */
  if (v->is_record)
    return false;

  /* Values a helper takes the address of need a frame slot. */
  if (v->needs_address)
    return false;

  if (is_aggregate(v))
    return false;

  return v->def_index >= 0;
}

static size_t slot_size(const ir_value *v) {
  size_t size = v->type.size ? v->type.size : 8;

  if (v->type.kind == SEMA_TYPE_INT || v->type.kind == SEMA_TYPE_PTR)
    size = 8;

  return (size + 7) & ~(size_t)7;
}

/*
 * Assigns stack offsets to values that need a home: aggregates, record fields,
 * spilled scalars and values whose range crosses a helper call. Register
 * allocated values keep their slot as a spill target only when they were
 * actually spilled, so stack_used reflects real usage.
 */
static void layout_stack(ir_program *prog) {
  int16_t top = 0;
  int16_t record_base = 0;
  size_t i;

  /*
   * Reserve the record staging area first: one area sized for the largest
   * record in this probe, shared by every out() call.
   */
  for (i = 0; i < prog->value_count; i++) {
    ir_value *v = prog->values[i];

    if (v->is_record && v->offset > record_base)
      record_base = v->offset;
  }

  if (record_base) {
    top = record_base;

    /* Translate record-relative offsets into frame offsets. */
    for (i = 0; i < prog->value_count; i++) {
      ir_value *v = prog->values[i];

      if (v->is_record)
        v->offset = (int16_t)(-v->offset);
    }
  }

  for (i = 0; i < prog->value_count; i++) {
    ir_value *v = prog->values[i];

    if (v->is_record)
      continue; /* already placed in the staging area above */

    /* Registers and immediates need no slot unless an address is taken. */
    if (!v->needs_address &&
        (v->loc_kind == IR_LOC_IMM || v->loc_kind == IR_LOC_REG))
      continue;

    top += (int16_t)slot_size(v);
    v->loc_kind = IR_LOC_STACK;
    v->offset = -top;
  }

  prog->stack_used = top;

  if (top > IR_MAX_STACK)
    fatal("probe '%s' needs %d bytes of eBPF stack, limit is %d\n",
          prog->probe->probe.name, top, IR_MAX_STACK);
}

/*
 * Calls split live ranges: a value that must survive a call cannot sit in a
 * caller-saved register, so it is forced onto the stack before allocation.
 */
static bool crosses_call(const ir_program *prog, const ir_value *v) {
  int i;

  for (i = v->def_index; i <= v->last_use && i < (int)prog->count; i++) {
    if (i < 0)
      continue;
    if (is_call(prog->insns[i].op))
      return true;
  }

  return false;
}

static void spill_to_stack(ir_value *v) {
  v->loc_kind = IR_LOC_STACK;
  v->reg = 0;
}

static void allocate_registers(ir_program *prog) {
  ir_value *occupant[ALLOCATABLE_COUNT] = {0};
  size_t i, r;

  for (i = 0; i < prog->value_count; i++) {
    ir_value *v = prog->values[i];
    int free_slot = -1;
    int victim = -1;

    if (!is_scalar_candidate(v))
      continue;

    if (crosses_call(prog, v))
      continue; /* stays in its stack slot */

    /* Release registers whose occupant is dead by this point. */
    for (r = 0; r < ALLOCATABLE_COUNT; r++) {
      if (occupant[r] && occupant[r]->last_use < v->def_index)
        occupant[r] = NULL;
      if (!occupant[r] && free_slot < 0)
        free_slot = (int)r;
    }

    if (free_slot >= 0) {
      v->loc_kind = IR_LOC_REG;
      v->reg = allocatable[free_slot];
      occupant[free_slot] = v;
      continue;
    }

    /* Spill whichever value is used furthest in the future. */
    for (r = 0; r < ALLOCATABLE_COUNT; r++) {
      if (!occupant[r])
        continue;
      if (victim < 0 || occupant[r]->last_use > occupant[victim]->last_use)
        victim = (int)r;
    }

    if (victim >= 0 && occupant[victim]->last_use > v->last_use) {
      spill_to_stack(occupant[victim]);
      v->loc_kind = IR_LOC_REG;
      v->reg = allocatable[victim];
      occupant[victim] = v;
    } else {
      spill_to_stack(v);
    }
  }
}

void ir_allocate(ir_program *prog) {
  allocate_registers(prog);
  layout_stack(prog);
}
