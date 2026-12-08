#include "arch.h"

#include <errno.h>
#include <stdint.h>
#include <string.h>

/* `struct pt_regs` field order on x86_64; the offset is index * width. */
static const char *reg_names[] = {"r15",   "r14", "r13", "r12",     "bp", "bx",
                                  "r11",   "r10", "r9",  "r8",      "ax", "cx",
                                  "dx",    "si",  "di",  "orig_ax", "ip", "cs",
                                  "flags", "sp",  "ss",  NULL};

int arch_reg_width(void) {
  return sizeof(uint64_t);
}

int arch_reg_atoi(const char *name) {
  int reg;

  for (reg = 0; reg_names[reg]; reg++) {
    if (!strcmp(reg_names[reg], name))
      return reg;
  }

  return -ENOENT;
}

/*
 * Maps an argument index to its register. This is the C ABI, not the syscall
 * ABI: the fourth argument is `cx`, not `r10`.
 */
int arch_reg_arg(int num) {
  switch (num) {
  case 0:
    return arch_reg_atoi("di");
  case 1:
    return arch_reg_atoi("si");
  case 2:
    return arch_reg_atoi("dx");
  case 3:
    return arch_reg_atoi("cx");
  case 4:
    return arch_reg_atoi("r8");
  case 5:
    return arch_reg_atoi("r9");
  }

  return -ENOSYS;
}
