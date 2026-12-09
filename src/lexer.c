#include "lexer.h"

#include <ctype.h>
#include <err.h>
#include <stdlib.h>
#include <string.h>

#include "log.h"
#include "memory.h"
#include "text.h"
#include "vector.h"

static int is_number(char *literal) {
  if (!*literal)
    return 0;
  while (*literal) {
    if (!isdigit(*literal))
      return 0;
    literal++;
  }
  return 1;
}

token_type classify_token_type(char *str) {
  static const struct {
    const char *keyword;
    token_type type;
  } keywords[] = {
      {"probe", TOKEN_PROBE},   {"kprobe", TOKEN_KPROBE},
      {"BEGIN", TOKEN_BEGIN},   {"END", TOKEN_END},
      {"if", TOKEN_IF},         {"else", TOKEN_ELSE},
      {"unroll", TOKEN_UNROLL}, {"for", TOKEN_FOR},
  };

  for (size_t i = 0; i < sizeof(keywords) / sizeof(keywords[0]); i++) {
    if (strcmp(str, keywords[i].keyword) == 0) {
      return keywords[i].type;
    }
  }

  if (is_number(str))
    return TOKEN_INT;

  return TOKEN_IDENT;
}

lexer_t *lexer_init(char *s) {
  lexer_t *l = xmalloc(sizeof(*l));

  l->input = string_duplicate(s);
  l->read_pos = 1;
  l->pos = 0;
  l->ch = l->input[0];
  l->line = 1;
  l->column = 1;
  l->token_line = 1;
  l->token_column = 1;

  return l;
}

/* Marks the start of the token that is about to be scanned. */
static void mark_token_start(lexer_t *l) {
  l->token_line = l->line;
  l->token_column = l->column;
}

static void advance_char(lexer_t *l) {
  if (l->ch) {
    if (l->ch == '\n') {
      l->line++;
      l->column = 1;
    } else {
      l->column++;
    }

    l->pos = l->read_pos;
    l->read_pos++;
    l->ch = l->input[l->pos];
  }
}

static void skip_whitespace(lexer_t *l) {
  while (l->ch &&
         (l->ch == ' ' || l->ch == '\n' || l->ch == '\r' || l->ch == '\t')) {
    advance_char(l);
  }
}

static token_t *token_alloc(lexer_t *lexer, token_type type) {
  token_t *token = xmalloc(sizeof(*token));

  token->type = type;
  token->pos.line = lexer->token_line;
  token->pos.column = lexer->token_column;
  return token;
}

static token_t *make_token(lexer_t *lexer, token_type type,
                           const char *literal) {
  token_t *token = token_alloc(lexer, type);

  token->literal = strdup(literal);
  advance_char(lexer);
  return token;
}

static token_t *make_token_with_literal(lexer_t *lexer, token_type type,
                                        char *literal) {
  token_t *token = token_alloc(lexer, type);

  token->literal = literal;
  return token;
}

static token_t *make_two_char_token(lexer_t *lexer, token_type type,
                                    const char *literal) {
  token_t *token = token_alloc(lexer, type);

  token->literal = strdup(literal);
  advance_char(lexer);
  advance_char(lexer);
  return token;
}

char *scan_string_literal(lexer_t *l) {
  size_t pos = l->pos + 1;
  size_t len;
  char *str;

  /* Skip the opening quote through advance_char() so lines stay counted. */
  advance_char(l);

  while (l->ch != '"' && l->ch != 0) {
    advance_char(l);
  }

  len = l->pos - pos;
  str = xmalloc(len + 1);

  memcpy(str, l->input + pos, len);
  str[len] = 0;

  /* An unterminated literal ends the input: never step past the terminator. */
  if (l->ch == '"')
    advance_char(l);

  return str;
}

char *scan_identifier(lexer_t *l) {
  size_t pos = l->pos;
  size_t len;
  char *ident;

  while (is_char(l->ch)) {
    advance_char(l);
  }
  len = l->pos - pos;

  ident = xmalloc(len + 1);
  memcpy(ident, l->input + pos, len);
  ident[len] = 0;

  return ident;
}

token_t *lexer_next_token(lexer_t *lexer) {
  skip_whitespace(lexer);
  mark_token_start(lexer);

  switch (lexer->ch) {
  case '"':
    return make_token_with_literal(lexer, TOKEN_STRING,
                                   scan_string_literal(lexer));

  case ',':
    return make_token(lexer, TOKEN_COMMA, ",");

  case '(':
    return make_token(lexer, TOKEN_LEFT_PAREN, "(");

  case ')':
    return make_token(lexer, TOKEN_RIGHT_PAREN, ")");

  case '[':
    return make_token(lexer, TOKEN_LEFT_BRACKET, "[");

  case ']':
    return make_token(lexer, TOKEN_RIGHT_BRACKET, "]");

  case '{':
    return make_token(lexer, TOKEN_LEFT_BRACE, "{");

  case '}':
    return make_token(lexer, TOKEN_RIGHT_BRACE, "}");

  case ';':
    return make_token(lexer, TOKEN_SEMICOLON, ";");

  case '+':
    return make_token(lexer, TOKEN_PLUS, "+");

  case '*':
    return make_token(lexer, TOKEN_STAR, "*");

  case '#':
    return make_token(lexer, TOKEN_HASH, "#");

  case '@':
    return make_token(lexer, TOKEN_AT, "@");

  case '/':
    if (lexer->input[lexer->read_pos] == '/') {
      while (lexer->input[lexer->pos] != '\n' &&
             lexer->input[lexer->pos] != '\0') {
        advance_char(lexer);
      }
      return lexer_next_token(lexer);
    }
    return make_token(lexer, TOKEN_SLASH, "/");

  case '<':
    if (lexer->input[lexer->read_pos] == '=') {
      return make_two_char_token(lexer, TOKEN_LE, "<=");
    }
    return make_token(lexer, TOKEN_LT, "<");

  case '>':
    if (lexer->input[lexer->read_pos] == '=') {
      return make_two_char_token(lexer, TOKEN_GE, ">=");
    }
    return make_token(lexer, TOKEN_GT, ">");

  case '-':
    if (lexer->input[lexer->read_pos] == '>') {
      return make_two_char_token(lexer, TOKEN_ACCESS, "->");
    }
    return make_token(lexer, TOKEN_SUB, "-");

  case '.':
    /* `..` separates the bounds of a for loop; `.` alone is field access. */
    if (lexer->input[lexer->read_pos] == '.') {
      return make_two_char_token(lexer, TOKEN_RANGE, "..");
    }
    return make_token(lexer, TOKEN_DOT, ".");

  case '=':
    if (lexer->input[lexer->read_pos] == '=') {
      return make_two_char_token(lexer, TOKEN_EQ, "==");
    }
    return make_token(lexer, TOKEN_ASSIGN, "=");

  case ':':
    if (lexer->input[lexer->read_pos] == '=') {
      return make_two_char_token(lexer, TOKEN_DECLARE, ":=");
    }
    return make_token(lexer, TOKEN_COLON, ":");

  case 0: {
    token_t *token = token_alloc(lexer, TOKEN_EOF);
    token->literal = "";
    return token;
  }
  default:
    break;
  }

  if (is_char(lexer->ch)) {
    char *ident = scan_identifier(lexer);
    return make_token_with_literal(lexer, classify_token_type(ident), ident);
  }

  token_t *token = token_alloc(lexer, TOKEN_ILLEGAL);
  token->literal = NULL;
  return token;
}

const char *token_to_str(token_type type) {
#define TYPE(_type, _type_str) [_type] = _type_str,
  static const char *strs[] = {TOKEN_TYPE_TABLE};
#undef TYPE
  return strs[type];
}

void token_destroy(token_t *tok) {
  if (tok->type != TOKEN_EOF) {
    free(tok->literal);
  }
  free(tok);
}

void lexer_destroy(lexer_t *lex) {
  free(lex->input);
  free(lex);
}