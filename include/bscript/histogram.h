#ifndef BSCRIPT_HISTOGRAM_H
#define BSCRIPT_HISTOGRAM_H

#include <stdint.h>
#include <stdio.h>

void histogram_print(FILE *stream, int log2, int64_t count, int64_t max);

#endif
