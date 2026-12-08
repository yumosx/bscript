#include "tracefs.h"

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "log.h"
#include "text.h"

/*
 * The debugfs location comes first because it is what older kernels and most
 * documentation assume; the dedicated tracefs mount is the fallback.
 */
static const char *roots[] = {"/sys/kernel/debug/tracing",
                              "/sys/kernel/tracing"};

const char *tracefs_root(void) {
  return roots[0];
}

char *tracefs_read(const char *relative) {
  size_t i;

  for (i = 0; i < ARRAY_SIZE(roots); i++) {
    char *path = NULL;
    char *content;

    if (asprintf(&path, "%s/%s", roots[i], relative) < 0)
      return NULL;

    /* Probed first so a missing mount point stays silent. */
    if (access(path, R_OK) == 0) {
      content = file_read_all(path);
      free(path);
      if (content)
        return content;
      continue;
    }

    free(path);
  }

  return NULL;
}
