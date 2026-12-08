#ifndef BSCRIPT_TEXT_H
#define BSCRIPT_TEXT_H

#include <stdbool.h>
#include <stdio.h>

char *string_duplicate(const char *string);
bool string_equal(const char *left, const char *right);
char *string_unescape(const char *string);
char *file_read_all(const char *path);
FILE *file_open_format(const char *mode, const char *format, ...)
    __attribute__((format(printf, 2, 3)));

#endif
