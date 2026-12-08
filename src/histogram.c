#include "histogram.h"

#include <inttypes.h>

#include "log.h"

#define HISTOGRAM_BAR_WIDTH 32

static void print_bar(FILE *stream, int64_t count, int64_t max) {
  int length = 0;

  if (count > 0 && max > 0) {
    length = (int)((count * HISTOGRAM_BAR_WIDTH + max / 2) / max);
    if (length < 1)
      length = 1;
    if (length > HISTOGRAM_BAR_WIDTH)
      length = HISTOGRAM_BAR_WIDTH;
  }

  fputc('|', stream);
  for (int i = 0; i < HISTOGRAM_BAR_WIDTH; i++)
    fputc(i < length ? '@' : ' ', stream);
  fputc('|', stream);
}

static int normalize_bucket(int log2, const char **suffix) {
  static const char *suffixes[] = {NULL, "k", "M", "G", "T", "P"};
  int index = 0;

  while (log2 >= 10 && index < (int)(ARRAY_SIZE(suffixes) - 1)) {
    log2 -= 10;
    index++;
  }
  *suffix = suffixes[index];
  return 1 << log2;
}

void histogram_print(FILE *stream, int log2, int64_t count, int64_t max) {
  int lower_bound, upper_bound;
  const char *lower_suffix, *upper_suffix;

  switch (log2) {
  case -1:
    fputs("\t         < 0", stream);
    break;
  case 0:
    fputs("\t           0", stream);
    break;
  case 1:
    fputs("\t           1", stream);
    break;
  default:
    lower_bound = normalize_bucket(log2 - 1, &lower_suffix);
    upper_bound = normalize_bucket(log2, &upper_suffix);
    fprintf(stream, "\t[%4d%s, %4d%s)", lower_bound, lower_suffix ?: "",
            upper_bound, upper_suffix ?: "");
  }

  fprintf(stream, "\t%8" PRId64 " ", count);
  print_bar(stream, count, max);
  fputc('\n', stream);
}
