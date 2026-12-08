#ifndef BSCRIPT_ARCH_H
#define BSCRIPT_ARCH_H

/*
 * Register access for kprobe programs.
 *
 * A kprobe program receives `struct pt_regs *` as its context, so `argN` is a
 * plain load at a fixed byte offset. The table below lists the saved registers
 * in `struct pt_regs` order, which makes the offset `index * width`.
 *
 * Only the arguments that the C ABI passes in registers are reachable this
 * way; x86_64 uses six (rdi, rsi, rdx, rcx, r8, r9), so `arg6` and above have
 * no register and are rejected.
 */

int arch_reg_width(void);
int arch_reg_atoi(const char *name);
int arch_reg_arg(int num);

#endif
