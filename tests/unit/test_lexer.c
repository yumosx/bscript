#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lexer.h"
#include "test_framework.h"

void test_single_char_tokens(test_suite_t *suite);
void test_two_char_tokens(test_suite_t *suite);
void test_range_tokens(test_suite_t *suite);
void test_keywords(test_suite_t *suite);
void test_identifiers(test_suite_t *suite);
void test_numbers(test_suite_t *suite);
void test_strings(test_suite_t *suite);
void test_comments(test_suite_t *suite);
void test_whitespace(test_suite_t *suite);
void test_illegal_tokens(test_suite_t *suite);
void test_eof(test_suite_t *suite);
void test_source_positions(test_suite_t *suite);

TEST_SUITE(lexer_tests) {
  TEST_CASE(single_char_tokens);
  TEST_CASE(two_char_tokens);
  TEST_CASE(range_tokens);
  TEST_CASE(keywords);
  TEST_CASE(identifiers);
  TEST_CASE(numbers);
  TEST_CASE(strings);
  TEST_CASE(comments);
  TEST_CASE(whitespace);
  TEST_CASE(illegal_tokens);
  TEST_CASE(eof);
  TEST_CASE(source_positions);
}

void test_single_char_tokens(test_suite_t *suite) {
  lexer_t *lexer = lexer_init(",");
  token_t *token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_COMMA, token->type);
  ASSERT_STR_EQ(",", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("(");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_LEFT_PAREN, token->type);
  ASSERT_STR_EQ("(", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init(")");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_RIGHT_PAREN, token->type);
  ASSERT_STR_EQ(")", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("[");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_LEFT_BRACKET, token->type);
  ASSERT_STR_EQ("[", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("]");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_RIGHT_BRACKET, token->type);
  ASSERT_STR_EQ("]", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("{");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_LEFT_BRACE, token->type);
  ASSERT_STR_EQ("{", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("}");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_RIGHT_BRACE, token->type);
  ASSERT_STR_EQ("}", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init(";");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_SEMICOLON, token->type);
  ASSERT_STR_EQ(";", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("+");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_PLUS, token->type);
  ASSERT_STR_EQ("+", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("*");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_STAR, token->type);
  ASSERT_STR_EQ("*", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("#");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_HASH, token->type);
  ASSERT_STR_EQ("#", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("/");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_SLASH, token->type);
  ASSERT_STR_EQ("/", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("-");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_SUB, token->type);
  ASSERT_STR_EQ("-", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("=");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_ASSIGN, token->type);
  ASSERT_STR_EQ("=", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init(":");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_COLON, token->type);
  ASSERT_STR_EQ(":", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init(".");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_DOT, token->type);
  ASSERT_STR_EQ(".", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);
}

void test_two_char_tokens(test_suite_t *suite) {
  lexer_t *lexer = lexer_init("<=");
  token_t *token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_LE, token->type);
  ASSERT_STR_EQ("<=", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init(">=");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_GE, token->type);
  ASSERT_STR_EQ(">=", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("->");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_ACCESS, token->type);
  ASSERT_STR_EQ("->", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("==");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_EQ, token->type);
  ASSERT_STR_EQ("==", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init(":=");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_DECLARE, token->type);
  ASSERT_STR_EQ(":=", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("..");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_RANGE, token->type);
  ASSERT_STR_EQ("..", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  /* A lone dot stays a field access. */
  lexer = lexer_init("a.b");
  token = lexer_next_token(lexer);
  ASSERT_EQ(TOKEN_IDENT, token->type);
  token_destroy(token);

  token = lexer_next_token(lexer);
  ASSERT_EQ(TOKEN_DOT, token->type);
  token_destroy(token);

  token = lexer_next_token(lexer);
  ASSERT_EQ(TOKEN_IDENT, token->type);
  ASSERT_STR_EQ("b", token->literal);
  token_destroy(token);
  lexer_destroy(lexer);
}

void test_range_tokens(test_suite_t *suite) {
  lexer_t *lexer = lexer_init("0..3");
  token_t *token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_INT, token->type);
  ASSERT_STR_EQ("0", token->literal);
  token_destroy(token);

  token = lexer_next_token(lexer);
  ASSERT_EQ(TOKEN_RANGE, token->type);
  ASSERT_STR_EQ("..", token->literal);
  token_destroy(token);

  token = lexer_next_token(lexer);
  ASSERT_EQ(TOKEN_INT, token->type);
  ASSERT_STR_EQ("3", token->literal);
  token_destroy(token);
  lexer_destroy(lexer);
}

void test_keywords(test_suite_t *suite) {
  lexer_t *lexer = lexer_init("probe");
  token_t *token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_PROBE, token->type);
  ASSERT_STR_EQ("probe", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("kprobe");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_KPROBE, token->type);
  ASSERT_STR_EQ("kprobe", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("BEGIN");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_BEGIN, token->type);
  ASSERT_STR_EQ("BEGIN", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("END");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_END, token->type);
  ASSERT_STR_EQ("END", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("if");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_IF, token->type);
  ASSERT_STR_EQ("if", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("unroll");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_UNROLL, token->type);
  ASSERT_STR_EQ("unroll", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("for");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_FOR, token->type);
  ASSERT_STR_EQ("for", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  /* `forx` is an identifier, not the keyword followed by `x`. */
  lexer = lexer_init("forx");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_IDENT, token->type);
  ASSERT_STR_EQ("forx", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);
}

void test_identifiers(test_suite_t *suite) {
  lexer_t *lexer = lexer_init("variable");
  token_t *token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_IDENT, token->type);
  ASSERT_STR_EQ("variable", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("my_var123");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_IDENT, token->type);
  ASSERT_STR_EQ("my_var123", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("_underscore");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_IDENT, token->type);
  ASSERT_STR_EQ("_underscore", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);
}

void test_numbers(test_suite_t *suite) {
  lexer_t *lexer = lexer_init("123");
  token_t *token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_INT, token->type);
  ASSERT_STR_EQ("123", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("0");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_INT, token->type);
  ASSERT_STR_EQ("0", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("999999");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_INT, token->type);
  ASSERT_STR_EQ("999999", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);
}

void test_strings(test_suite_t *suite) {
  lexer_t *lexer = lexer_init("\"hello\"");
  token_t *token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_STRING, token->type);
  ASSERT_STR_EQ("hello", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("\"world\"");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_STRING, token->type);
  ASSERT_STR_EQ("world", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("\"\"");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_STRING, token->type);
  ASSERT_STR_EQ("", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  /* An unterminated literal must stop at the end of the input. */
  lexer = lexer_init("\"unterminated");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_STRING, token->type);
  ASSERT_STR_EQ("unterminated", token->literal);

  token_destroy(token);

  token = lexer_next_token(lexer);
  ASSERT_EQ(TOKEN_EOF, token->type);
  ASSERT_STR_EQ("", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);
}

void test_comments(test_suite_t *suite) {
  lexer_t *lexer = lexer_init("// this is a comment\nprobe");
  token_t *token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_PROBE, token->type);
  ASSERT_STR_EQ("probe", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("// comment\n123");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_INT, token->type);
  ASSERT_STR_EQ("123", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("// comment without newline");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_EOF, token->type);

  token_destroy(token);
  lexer_destroy(lexer);
}

void test_whitespace(test_suite_t *suite) {
  lexer_t *lexer = lexer_init("   probe");
  token_t *token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_PROBE, token->type);
  ASSERT_STR_EQ("probe", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("\t\t123");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_INT, token->type);
  ASSERT_STR_EQ("123", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("\n\nvariable");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_IDENT, token->type);
  ASSERT_STR_EQ("variable", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("\r\r\rhello");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_IDENT, token->type);
  ASSERT_STR_EQ("hello", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);
}

void test_illegal_tokens(test_suite_t *suite) {
  lexer_t *lexer = lexer_init("@");
  token_t *token = lexer_next_token(lexer);

  /* '@' introduces a map kind suffix such as `@array`. */
  ASSERT_EQ(TOKEN_AT, token->type);
  ASSERT_STR_EQ("@", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("$");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_ILLEGAL, token->type);
  ASSERT_NULL(token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("%");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_ILLEGAL, token->type);
  ASSERT_NULL(token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  /* The old `|>` pipeline operator is gone; a bare `|` is not a token. */
  lexer = lexer_init("|>");
  token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_ILLEGAL, token->type);

  token_destroy(token);
  lexer_destroy(lexer);
}

void test_eof(test_suite_t *suite) {
  lexer_t *lexer = lexer_init("");
  token_t *token = lexer_next_token(lexer);

  ASSERT_EQ(TOKEN_EOF, token->type);
  ASSERT_STR_EQ("", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);

  lexer = lexer_init("probe");
  token = lexer_next_token(lexer);
  token_destroy(token);

  token = lexer_next_token(lexer);
  ASSERT_EQ(TOKEN_EOF, token->type);
  ASSERT_STR_EQ("", token->literal);

  token_destroy(token);
  lexer_destroy(lexer);
}

void test_source_positions(test_suite_t *suite) {
  lexer_t *lexer = lexer_init("probe a {\n  x := 1;\n}\n");
  token_t *token;

  token = lexer_next_token(lexer);
  ASSERT_EQ(TOKEN_PROBE, token->type);
  ASSERT_EQ(1, token->pos.line);
  ASSERT_EQ(1, token->pos.column);
  token_destroy(token);

  token = lexer_next_token(lexer);
  ASSERT_EQ(TOKEN_IDENT, token->type);
  ASSERT_EQ(1, token->pos.line);
  ASSERT_EQ(7, token->pos.column);
  token_destroy(token);

  token = lexer_next_token(lexer);
  ASSERT_EQ(TOKEN_LEFT_BRACE, token->type);
  ASSERT_EQ(1, token->pos.line);
  ASSERT_EQ(9, token->pos.column);
  token_destroy(token);

  token = lexer_next_token(lexer);
  ASSERT_EQ(TOKEN_IDENT, token->type);
  ASSERT_EQ(2, token->pos.line);
  ASSERT_EQ(3, token->pos.column);
  token_destroy(token);

  token = lexer_next_token(lexer);
  ASSERT_EQ(TOKEN_DECLARE, token->type);
  ASSERT_EQ(2, token->pos.line);
  ASSERT_EQ(5, token->pos.column);
  token_destroy(token);

  token = lexer_next_token(lexer);
  ASSERT_EQ(TOKEN_INT, token->type);
  ASSERT_EQ(2, token->pos.line);
  ASSERT_EQ(8, token->pos.column);
  token_destroy(token);

  token = lexer_next_token(lexer);
  ASSERT_EQ(TOKEN_SEMICOLON, token->type);
  token_destroy(token);

  token = lexer_next_token(lexer);
  ASSERT_EQ(TOKEN_RIGHT_BRACE, token->type);
  ASSERT_EQ(3, token->pos.line);
  ASSERT_EQ(1, token->pos.column);
  token_destroy(token);

  token = lexer_next_token(lexer);
  ASSERT_EQ(TOKEN_EOF, token->type);
  ASSERT_EQ(4, token->pos.line);
  ASSERT_EQ(1, token->pos.column);
  token_destroy(token);

  /* Comments and string literals must not lose the line count. */
  lexer_destroy(lexer);
  lexer = lexer_init("// one\n// two\n\"a\nb\" x");
  token = lexer_next_token(lexer);
  ASSERT_EQ(TOKEN_STRING, token->type);
  ASSERT_EQ(3, token->pos.line);
  ASSERT_EQ(1, token->pos.column);
  token_destroy(token);

  token = lexer_next_token(lexer);
  ASSERT_EQ(TOKEN_IDENT, token->type);
  ASSERT_EQ(4, token->pos.line);
  ASSERT_EQ(4, token->pos.column);
  token_destroy(token);
  lexer_destroy(lexer);
}

int main(int argc, char *argv[]) {
  test_suite_t *suite = test_suite_create("Lexer Tests");
  g_current_suite = suite;

  test_suite_lexer_tests(suite);

  test_suite_print_results(suite);

  int exit_code = (suite->failed == 0) ? 0 : 1;
  test_suite_destroy(suite);

  return exit_code;
}
