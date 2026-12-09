#include "parser.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "memory.h"
#include "text.h"

#define PARSER_LOOKAHEAD 4
#define PARSER_ERROR_SIZE 256

/* Infix binding powers; a higher value binds tighter. */
typedef enum precedence_t {
  PREC_LOWEST = 0,
  PREC_EQUAL,   /* == */
  PREC_COMPARE, /* < <= > >= */
  PREC_SUM,     /* + - */
  PREC_PRODUCT, /* * / */
  PREC_ACCESS,  /* -> */
} precedence_t;

struct parser_t {
  lexer_t *lexer;
  token_t *tokens[PARSER_LOOKAHEAD]; /* tokens[0] is the cursor */
  size_t position;                   /* number of consumed tokens */
  char error[PARSER_ERROR_SIZE];
};

static node_t *parse_block(parser_t *parser);
static node_t *parse_expression(parser_t *parser, precedence_t min_precedence);
static node_t *parse_statement(parser_t *parser);

/* Token cursor */

static token_t *peek(const parser_t *parser, size_t distance) {
  return parser->tokens[distance];
}

static token_t *current(const parser_t *parser) {
  return peek(parser, 0);
}

static token_type current_type(const parser_t *parser) {
  return current(parser)->type;
}

static token_type next_type(const parser_t *parser) {
  return peek(parser, 1)->type;
}

static bool at(const parser_t *parser, token_type type) {
  return current_type(parser) == type;
}

static void shift(parser_t *parser) {
  size_t i;

  token_destroy(parser->tokens[0]);

  for (i = 1; i < PARSER_LOOKAHEAD; i++)
    parser->tokens[i - 1] = parser->tokens[i];

  parser->tokens[PARSER_LOOKAHEAD - 1] = lexer_next_token(parser->lexer);
  parser->position++;
}

static bool match(parser_t *parser, token_type type) {
  if (!at(parser, type))
    return false;

  shift(parser);
  return true;
}

/* Errors */

static bool failed(const parser_t *parser) {
  return parser->error[0] != '\0';
}

static void set_error(parser_t *parser, const char *format, ...)
    __attribute__((format(printf, 2, 3)));

static void set_error(parser_t *parser, const char *format, ...) {
  va_list arguments;

  if (failed(parser))
    return;

  va_start(arguments, format);
  vsnprintf(parser->error, sizeof(parser->error), format, arguments);
  va_end(arguments);
}

static const char *token_literal(const token_t *token) {
  return token->literal ? token->literal : "";
}

/*
 * Reports the cursor token as unexpected. The token position lets a caller map
 * the message back to the source until the lexer tracks line numbers.
 */
static void set_unexpected(parser_t *parser, const char *expected) {
  const char *literal = token_literal(current(parser));

  if (*literal)
    set_error(parser, "expected %s, got %s '%s' (token %zu)", expected,
              token_to_str(current_type(parser)), literal, parser->position);
  else
    set_error(parser, "expected %s, got %s (token %zu)", expected,
              token_to_str(current_type(parser)), parser->position);
}

static node_t *unexpected(parser_t *parser, token_type expected) {
  set_unexpected(parser, token_to_str(expected));
  return NULL;
}

static node_t *expected_expression(parser_t *parser) {
  set_unexpected(parser, "an expression");
  return NULL;
}

/* Consumes `type` or records the expectation as the parse error. */
static bool expect_token(parser_t *parser, token_type type) {
  if (!at(parser, type)) {
    unexpected(parser, type);
    return false;
  }

  shift(parser);
  return true;
}

/* Consumes `type` and returns a copy of its literal, or NULL on error. */
static char *take_literal(parser_t *parser, token_type type) {
  char *literal;

  if (!at(parser, type)) {
    unexpected(parser, type);
    return NULL;
  }

  literal = string_duplicate(token_literal(current(parser)));
  shift(parser);

  return literal;
}

/* Operators */

static precedence_t infix_precedence(token_type type) {
  switch (type) {
  case TOKEN_EQ:
    return PREC_EQUAL;
  case TOKEN_LT:
  case TOKEN_LE:
  case TOKEN_GT:
  case TOKEN_GE:
    return PREC_COMPARE;
  case TOKEN_PLUS:
  case TOKEN_SUB:
    return PREC_SUM;
  case TOKEN_STAR:
  case TOKEN_SLASH:
    return PREC_PRODUCT;
  case TOKEN_ACCESS:
    return PREC_ACCESS;
  default:
    return PREC_LOWEST;
  }
}

static int infix_opcode(token_type type) {
  switch (type) {
  case TOKEN_EQ:
    return OP_EQ;
  case TOKEN_LT:
    return OP_LT;
  case TOKEN_LE:
    return OP_LE;
  case TOKEN_GT:
    return OP_GT;
  case TOKEN_GE:
    return OP_GE;
  case TOKEN_PLUS:
    return OP_ADD;
  case TOKEN_SUB:
    return OP_SUB;
  case TOKEN_STAR:
    return OP_MUL;
  case TOKEN_SLASH:
    return OP_DIV;
  case TOKEN_ACCESS:
    return OP_ACCESS;
  default:
    return OP_ILLEGAL;
  }
}

/* Lists */

static void append_node(node_t **head, node_t **tail, node_t *node) {
  node->next = NULL;

  if (*tail)
    (*tail)->next = node;
  else
    *head = node;

  *tail = node;
}

static bool is_lvalue(const node_t *node) {
  return node->type == NODE_VAR || node->type == NODE_MAP;
}

static int64_t parse_integer(const char *literal) {
  int64_t value = 0;

  while (*literal >= '0' && *literal <= '9') {
    int digit = *literal++ - '0';

    if (value > (INT64_MAX - digit) / 10)
      return INT64_MAX;
    value = value * 10 + digit;
  }

  return value;
}

/*
 * Parses a delimited argument list. The opening token is at the cursor. An
 * empty list is not an error: it produces no nodes and returns NULL together
 * with an empty error state.
 */
static node_t *parse_arguments(parser_t *parser, token_type closing) {
  node_t *head = NULL, *tail = NULL, *argument;

  shift(parser); /* opening token */

  if (at(parser, closing)) {
    shift(parser);
    return NULL;
  }

  for (;;) {
    argument = parse_expression(parser, PREC_LOWEST);
    if (!argument)
      break;

    append_node(&head, &tail, argument);

    if (!match(parser, TOKEN_COMMA))
      break;
  }

  if (failed(parser)) {
    free_node_list(head);
    return NULL;
  }

  if (!expect_token(parser, closing)) {
    free_node_list(head);
    return NULL;
  }

  return head;
}

/*
 * Gives the name of a callee or map target to its parent node. The name is
 * moved out of the temporary node so ownership stays with one node only.
 */
static char *take_name(parser_t *parser, node_t *node, const char *expected) {
  char *name;

  if (node->type != NODE_VAR) {
    set_error(parser, "expected %s, got a %s expression (token %zu)", expected,
              node->type == NODE_MAP ? "map" : "non-name", parser->position);
    free_node(node);
    return NULL;
  }

  name = node->name;
  node->name = NULL;
  free_node(node);

  return name;
}

static node_t *finish_call(parser_t *parser, node_t *callee) {
  char *name = take_name(parser, callee, "a function name");
  node_t *arguments;

  if (!name)
    return NULL;

  arguments = parse_arguments(parser, TOKEN_RIGHT_PAREN);
  if (!arguments && failed(parser)) {
    free(name);
    return NULL;
  }

  return node_call_new(name, arguments);
}

static node_t *finish_map(parser_t *parser, node_t *target) {
  char *name = take_name(parser, target, "a map name");
  node_t *keys;

  if (!name)
    return NULL;

  keys = parse_arguments(parser, TOKEN_RIGHT_BRACKET);
  if (!keys) {
    if (failed(parser)) {
      free(name);
      return NULL;
    }

    set_error(parser, "a map index requires at least one key (token %zu)",
              parser->position);
    free(name);
    return NULL;
  }

  return node_map_new(name, keys);
}

/*
 * `map[key].count()` is a map method call: the node is an NODE_EXPR with
 * OP_METHOD, `expr.left` being the map and `expr.right` the method call. The
 * receiver must already be a map, so a method name can never be attached to a
 * scalar expression by accident.
 */
static node_t *finish_map_method(parser_t *parser, node_t *target) {
  char *name;
  node_t *arguments;

  if (target->type != NODE_MAP) {
    set_error(parser,
              "a map method call needs a map to the left of '.', for example "
              "map[key].count() (token %zu)",
              parser->position);
    free_node(target);
    return NULL;
  }

  shift(parser); /* '.' */

  name = take_literal(parser, TOKEN_IDENT);
  if (!name) {
    free_node(target);
    return NULL;
  }

  /* parse_arguments() consumes the opening token itself. */
  if (!at(parser, TOKEN_LEFT_PAREN)) {
    unexpected(parser, TOKEN_LEFT_PAREN);
    free(name);
    free_node(target);
    return NULL;
  }

  arguments = parse_arguments(parser, TOKEN_RIGHT_PAREN);
  if (!arguments && failed(parser)) {
    free(name);
    free_node(target);
    return NULL;
  }

  return node_expr_new(OP_METHOD, target, node_call_new(name, arguments));
}

/* Expressions */

static node_t *parse_primary(parser_t *parser) {
  node_t *primary;
  source_pos_t pos = current(parser)->pos;

  if (match(parser, TOKEN_SUB)) {
    node_t *right = parse_primary(parser);

    if (!right)
      return NULL;
    primary = node_expr_new(OP_NEG, NULL, right);
    primary->pos = pos;
    return primary;
  }

  if (match(parser, TOKEN_LEFT_PAREN)) {
    primary = parse_expression(parser, PREC_LOWEST);
    if (!primary)
      return NULL;
    if (!expect_token(parser, TOKEN_RIGHT_PAREN)) {
      free_node(primary);
      return NULL;
    }
    return primary;
  }

  switch (current_type(parser)) {
  case TOKEN_INT:
    primary = node_int_new(parse_integer(token_literal(current(parser))));
    break;
  case TOKEN_IDENT:
    primary = node_var_new(string_duplicate(token_literal(current(parser))));
    break;
  case TOKEN_STRING:
    primary = node_str_new(string_duplicate(token_literal(current(parser))));
    break;
  default:
    return expected_expression(parser);
  }

  primary->pos = pos;
  shift(parser);
  return primary;
}

static node_t *parse_expression(parser_t *parser, precedence_t min_precedence) {
  node_t *left = parse_primary(parser);
  source_pos_t pos;

  if (!left)
    return NULL;

  pos = left->pos;

  for (;;) {
    if (at(parser, TOKEN_LEFT_PAREN)) {
      left = finish_call(parser, left);
    } else if (at(parser, TOKEN_LEFT_BRACKET)) {
      left = finish_map(parser, left);
    } else if (at(parser, TOKEN_DOT)) {
      left = finish_map_method(parser, left);
    } else {
      break;
    }

    if (!left)
      return NULL;

    /* Postfix forms report the position of their target. */
    left->pos = pos;
  }

  for (;;) {
    precedence_t precedence = infix_precedence(current_type(parser));
    node_t *right;
    int opcode;

    if (precedence <= min_precedence)
      break;

    opcode = infix_opcode(current_type(parser));
    shift(parser);

    right = parse_expression(parser, precedence);
    if (!right) {
      free_node(left);
      return NULL;
    }

    left = node_expr_new(opcode, left, right);
    left->pos = pos;
  }

  return left;
}

/*
 * A cast is only valid as a declaration value, so it is parsed here instead of
 * inside a general expression: `handle := (sk_buff*) arg0;`.
 */
static node_t *parse_initializer(parser_t *parser) {
  char *type, *value;
  source_pos_t pos = current(parser)->pos;
  node_t *cast;

  if (!at(parser, TOKEN_LEFT_PAREN) || next_type(parser) != TOKEN_IDENT)
    return parse_expression(parser, PREC_LOWEST);

  if (peek(parser, 2)->type != TOKEN_STAR &&
      !(peek(parser, 2)->type == TOKEN_RIGHT_PAREN &&
        peek(parser, 3)->type == TOKEN_IDENT))
    return parse_expression(parser, PREC_LOWEST);

  shift(parser); /* '(' */

  type = take_literal(parser, TOKEN_IDENT);
  if (!type)
    return NULL;

  if (!expect_token(parser, TOKEN_STAR) ||
      !expect_token(parser, TOKEN_RIGHT_PAREN)) {
    free(type);
    return NULL;
  }

  value = take_literal(parser, TOKEN_IDENT);
  if (!value) {
    free(type);
    return NULL;
  }

  cast = node_cast_new(type, value);
  cast->pos = pos;
  return cast;
}

/* Statements */

static node_t *parse_declaration(parser_t *parser, node_t *target) {
  node_t *value;

  if (!is_lvalue(target)) {
    set_error(parser,
              "expected a variable or map name to the left of ':=' "
              "(token %zu)",
              parser->position);
    free_node(target);
    return NULL;
  }

  value = parse_initializer(parser);
  if (!value) {
    free_node(target);
    return NULL;
  }

  if (!expect_token(parser, TOKEN_SEMICOLON)) {
    free_node(target);
    free_node(value);
    return NULL;
  }

  return node_dec_new(target, value);
}

static node_t *parse_assignment(parser_t *parser, node_t *target) {
  node_t *value;

  if (!is_lvalue(target)) {
    set_error(parser,
              "expected a variable or map name to the left of '=' "
              "(token %zu)",
              parser->position);
    free_node(target);
    return NULL;
  }

  value = parse_expression(parser, PREC_LOWEST);
  if (!value) {
    free_node(target);
    return NULL;
  }

  if (!expect_token(parser, TOKEN_SEMICOLON)) {
    free_node(target);
    free_node(value);
    return NULL;
  }

  return node_assign_new(target, value);
}

static node_t *parse_simple_statement(parser_t *parser) {
  node_t *target = parse_expression(parser, PREC_LOWEST);

  if (!target)
    return NULL;

  if (match(parser, TOKEN_DECLARE)) {
    node_t *decl = parse_declaration(parser, target);
    if (decl)
      decl->pos = target->pos;
    return decl;
  }

  if (match(parser, TOKEN_ASSIGN)) {
    node_t *assign = parse_assignment(parser, target);
    if (assign)
      assign->pos = target->pos;
    return assign;
  }

  if (!expect_token(parser, TOKEN_SEMICOLON)) {
    free_node(target);
    return NULL;
  }

  return target;
}

static node_t *parse_if_statement(parser_t *parser) {
  node_t *condition, *then_stmts, *else_stmts = NULL, *result;
  source_pos_t pos = current(parser)->pos;

  shift(parser); /* 'if' */

  if (!expect_token(parser, TOKEN_LEFT_PAREN))
    return NULL;

  condition = parse_expression(parser, PREC_LOWEST);
  if (!condition)
    return NULL;

  if (!expect_token(parser, TOKEN_RIGHT_PAREN)) {
    free_node(condition);
    return NULL;
  }

  then_stmts = parse_block(parser);
  if (!then_stmts && failed(parser)) {
    free_node(condition);
    return NULL;
  }

  if (match(parser, TOKEN_ELSE)) {
    else_stmts =
        at(parser, TOKEN_IF) ? parse_if_statement(parser) : parse_block(parser);

    if (!else_stmts && failed(parser)) {
      free_node(condition);
      free_node_list(then_stmts);
      return NULL;
    }
  }

  result = node_if_new(condition, then_stmts, else_stmts);
  result->pos = pos;
  return result;
}

static node_t *parse_unroll_statement(parser_t *parser) {
  size_t count;
  node_t *stmts;

  shift(parser); /* 'unroll' */

  if (!at(parser, TOKEN_INT))
    return unexpected(parser, TOKEN_INT);

  count = parse_integer(token_literal(current(parser)));
  shift(parser);

  stmts = parse_block(parser);
  if (!stmts && failed(parser))
    return NULL;

  return node_unroll_new(count, stmts);
}

/*
 * `for (i : start..end) { ... }` counts over a range, and `for (kv : map)`
 * names a single iterable. Both forms start with one expression; only a `..`
 * turns it into a range, so the second expression decides which shape the node
 * gets and semantic analysis reports the iterable it cannot handle.
 *
 * `..` is not an operator: the expression parser stops at it because it has no
 * binding power, which keeps `start..end` from being read as two comparisons.
 */
static node_t *parse_for_statement(parser_t *parser) {
  source_pos_t pos = current(parser)->pos;
  source_pos_t var_pos;
  char *name;
  node_t *var, *first, *end = NULL, *stmts, *result;

  shift(parser); /* 'for' */

  if (!expect_token(parser, TOKEN_LEFT_PAREN))
    return NULL;

  if (!at(parser, TOKEN_IDENT))
    return unexpected(parser, TOKEN_IDENT);

  var_pos = current(parser)->pos;
  name = take_literal(parser, TOKEN_IDENT);
  if (!name)
    return NULL;

  var = node_var_new(name);
  var->pos = var_pos;

  if (!expect_token(parser, TOKEN_COLON)) {
    free_node(var);
    return NULL;
  }

  first = parse_expression(parser, PREC_LOWEST);
  if (!first) {
    free_node(var);
    return NULL;
  }

  if (match(parser, TOKEN_RANGE)) {
    end = parse_expression(parser, PREC_LOWEST);
    if (!end) {
      free_node(var);
      free_node(first);
      return NULL;
    }
  }

  if (!expect_token(parser, TOKEN_RIGHT_PAREN)) {
    free_node(var);
    free_node(first);
    free_node(end);
    return NULL;
  }

  stmts = parse_block(parser);
  if (!stmts && failed(parser)) {
    free_node(var);
    free_node(first);
    free_node(end);
    return NULL;
  }

  result =
      node_for_new(var, end ? first : NULL, end, end ? NULL : first, stmts);
  result->pos = pos;
  return result;
}

static node_t *parse_statement(parser_t *parser) {
  switch (current_type(parser)) {
  case TOKEN_IF:
    return parse_if_statement(parser);
  case TOKEN_UNROLL:
    return parse_unroll_statement(parser);
  case TOKEN_FOR:
    return parse_for_statement(parser);
  default:
    return parse_simple_statement(parser);
  }
}

static node_t *parse_statement_list(parser_t *parser) {
  node_t *head = NULL, *tail = NULL, *statement;

  while (!at(parser, TOKEN_RIGHT_BRACE) && !at(parser, TOKEN_EOF)) {
    statement = parse_statement(parser);
    if (!statement) {
      free_node_list(head);
      return NULL;
    }

    append_node(&head, &tail, statement);
  }

  return head;
}

static node_t *parse_block(parser_t *parser) {
  node_t *stmts;

  if (!expect_token(parser, TOKEN_LEFT_BRACE))
    return NULL;

  stmts = parse_statement_list(parser);
  if (!stmts && failed(parser))
    return NULL;

  if (!expect_token(parser, TOKEN_RIGHT_BRACE)) {
    free_node_list(stmts);
    return NULL;
  }

  return stmts;
}

/* Program items */

/*
 * `map enter: str[int];` declares a global map: value type first, key type in
 * brackets, mirroring how `enter[pid()]` yields a value. Hash is the default
 * kind; an optional `@array` suffix selects an array map.
 *
 * `map` is recognised by context, not as a keyword, so a variable named `map`
 * keeps working.
 */
static bool at_map_declaration(const parser_t *parser) {
  return at(parser, TOKEN_IDENT) &&
         strcmp(token_literal(current(parser)), "map") == 0 &&
         next_type(parser) == TOKEN_IDENT;
}

/* Optional `@array` / `@hash` suffix; the default kind is hash. */
static char *parse_map_kind(parser_t *parser) {
  char *kind;

  if (!at(parser, TOKEN_AT))
    return string_duplicate("hash");

  shift(parser); /* '@' */

  kind = take_literal(parser, TOKEN_IDENT);
  if (!kind)
    return NULL;

  return kind;
}

static node_t *parse_map_declaration(parser_t *parser) {
  source_pos_t pos = current(parser)->pos;
  char *name = NULL, *kind = NULL, *key = NULL, *value = NULL;

  shift(parser); /* 'map' */

  name = take_literal(parser, TOKEN_IDENT);
  if (!name)
    return NULL;

  if (!expect_token(parser, TOKEN_COLON))
    goto error;

  value = take_literal(parser, TOKEN_IDENT);
  if (!value)
    goto error;

  if (!expect_token(parser, TOKEN_LEFT_BRACKET))
    goto error;

  key = take_literal(parser, TOKEN_IDENT);
  if (!key)
    goto error;

  if (!expect_token(parser, TOKEN_RIGHT_BRACKET))
    goto error;

  kind = parse_map_kind(parser);
  if (!kind)
    goto error;

  if (!expect_token(parser, TOKEN_SEMICOLON))
    goto error;

  return node_map_decl_new(name, kind, key, value, pos);

error:
  free(name);
  free(kind);
  free(key);
  free(value);
  return NULL;
}

static node_t *parse_special_block(parser_t *parser) {
  char *name = string_duplicate(token_literal(current(parser)));
  source_pos_t pos = current(parser)->pos;
  node_t *stmts, *result;

  shift(parser);

  stmts = parse_block(parser);
  if (!stmts && failed(parser)) {
    free(name);
    return NULL;
  }

  result = node_test_new(name, stmts);
  result->pos = pos;
  return result;
}

/*
 * The category is kept exactly as the script writes it; `probe 类别:事件`
 * becomes `类别/事件`. The parser only builds a name, so a category that does
 * not match a kernel `events/` directory is reported later, where the path is
 * used.
 */
static node_t *parse_probe(parser_t *parser) {
  char *category, *event, *name;
  size_t size;
  node_t *stmts, *result;
  source_pos_t pos = current(parser)->pos;

  shift(parser); /* 'probe' */

  category = take_literal(parser, TOKEN_IDENT);
  if (!category)
    return NULL;

  if (!expect_token(parser, TOKEN_COLON)) {
    free(category);
    return NULL;
  }

  event = take_literal(parser, TOKEN_IDENT);
  if (!event) {
    free(category);
    return NULL;
  }

  size = strlen(category) + strlen(event) + 2;
  name = xmalloc(size);
  snprintf(name, size, "%s/%s", category, event);
  free(category);
  free(event);

  stmts = parse_block(parser);
  if (!stmts && failed(parser)) {
    free(name);
    return NULL;
  }

  result = node_probe_new(name, stmts);
  result->pos = pos;
  return result;
}

static node_t *parse_kprobe(parser_t *parser) {
  char *name;
  node_t *stmts, *result;
  source_pos_t pos = current(parser)->pos;

  shift(parser); /* 'kprobe' */

  name = take_literal(parser, TOKEN_IDENT);
  if (!name)
    return NULL;

  stmts = parse_block(parser);
  if (!stmts && failed(parser)) {
    free(name);
    return NULL;
  }

  result = node_kprobe_new(name, stmts);
  result->pos = pos;
  return result;
}

static node_t *parse_item(parser_t *parser) {
  switch (current_type(parser)) {
  case TOKEN_PROBE:
    return parse_probe(parser);
  case TOKEN_KPROBE:
    return parse_kprobe(parser);
  case TOKEN_BEGIN:
  case TOKEN_END:
    return parse_special_block(parser);
  case TOKEN_IDENT:
    if (at_map_declaration(parser))
      return parse_map_declaration(parser);
    /* fall through */
  default:
    set_unexpected(parser, "map, probe, kprobe, BEGIN, or END");
    return NULL;
  }
}

/* Program */

parser_t *parser_init(lexer_t *lexer) {
  parser_t *parser = xcalloc(1, sizeof(*parser));
  size_t i;

  parser->lexer = lexer;

  for (i = 0; i < PARSER_LOOKAHEAD; i++)
    parser->tokens[i] = lexer_next_token(lexer);

  return parser;
}

node_t *parse_program(parser_t *parser) {
  node_t *head = NULL, *tail = NULL, *item;

  if (failed(parser))
    return NULL;

  while (!at(parser, TOKEN_EOF)) {
    item = parse_item(parser);
    if (!item) {
      free_node_list(head);
      return NULL;
    }

    append_node(&head, &tail, item);
  }

  if (!head) {
    set_error(parser, "expected probe, kprobe, BEGIN, or END, got an empty "
                      "script");
    return NULL;
  }

  return head;
}

const char *parser_error(const parser_t *parser) {
  return parser ? parser->error : "";
}

void parser_destroy(parser_t *parser) {
  size_t i;

  if (!parser)
    return;

  for (i = 0; i < PARSER_LOOKAHEAD; i++)
    token_destroy(parser->tokens[i]);

  lexer_destroy(parser->lexer);
  free(parser);
}
