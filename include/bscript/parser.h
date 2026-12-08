#ifndef BSCRIPT_PARSER_H
#define BSCRIPT_PARSER_H

#include <stddef.h>

#include "ast.h"
#include "lexer.h"

/*
 * Recursive descent parser for the bscript dialect.
 *
 * Grammar
 * -------
 *   program     := item+
 *   item        := "probe" IDENT ":" IDENT block
 *                | "kprobe" IDENT block
 *                | ("BEGIN" | "END") block
 *                | "map" IDENT ":" IDENT "[" IDENT "]" ("@" IDENT)? ";"
 *   block       := "{" statement* "}"
 *   statement   := "if" "(" expression ")" block ("else" (block | statement))?
 *                | "unroll" INT block
 *                | "for" "(" IDENT ":" expression (".." expression)? ")" block
 *                | lvalue ":=" (cast | expression) ";"
 *                | lvalue "=" expression ";"
 *                | expression ";"
 *   cast        := "(" IDENT "*" ")" IDENT
 *   lvalue      := IDENT | IDENT "[" argument ("," argument)* "]"
 *   expression  := binary expression with these precedences, loosest first:
 *                  "=="  "< <= > >="  "+ -"  "* /"  "->"
 *                  postfix "(" argument, ... ")", "[" argument, ... "]"
 *                  and "." IDENT "(" argument, ... ")"
 *                  primary INT | STRING | IDENT
 *
 * Declarations and assignments are statements, not operators: the parser never
 * hides a symbol definition inside an expression.
 *
 * A map method call is written `map[key].count()` and becomes an NODE_EXPR with
 * opcode OP_METHOD, the map on the left and the method call on the right.
 *
 * `map enter: str[int];` declares a global map at top level and becomes
 * NODE_MAP_DECL: the value type comes first, the key type is in brackets, and
 * an optional `@array` suffix overrides the default hash kind.
 * `map` is not a reserved word: it starts a declaration only when an
 * identifier follows it at item level.
 *
 * Errors
 * ------
 * parse_program() returns NULL when the source is not valid and never exits the
 * process. parser_error() describes the first problem found, in terms of the
 * expected construct, the token found and the token position. The caller keeps
 * ownership of the parser and must call parser_destroy().
 */

typedef struct parser_t parser_t;

parser_t *parser_init(lexer_t *lexer);
node_t *parse_program(parser_t *parser);
const char *parser_error(const parser_t *parser);
void parser_destroy(parser_t *parser);

#endif
