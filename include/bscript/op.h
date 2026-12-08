#ifndef BSCRIPT_OP_H
#define BSCRIPT_OP_H

typedef enum op_t {
  OP_ILLEGAL,
  OP_ADD,
  OP_SUB,
  OP_MUL,
  OP_DIV,
  OP_OR,
  OP_AND,
  OP_LSH,
  OP_RSH,
  OP_NEG,
  OP_MOD,
  OP_XOR,
  OP_MOV,
  OP_EQ,
  OP_GT,
  OP_GE,
  OP_LT,
  OP_LE,
  OP_NE,
  OP_JSGT,
  OP_JA,
  OP_METHOD,
  OP_ACCESS,
} op_t;

#endif
