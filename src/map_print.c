#include "map_print.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

#include "bpf_sys.h"
#include "kernel_types.h"
#include "log.h"
#include "memory.h"

/*
 * Dumps maps through the bpf() syscall: walk the keys with
 * BPF_MAP_GET_NEXT_KEY, read each value with BPF_MAP_LOOKUP_ELEM, then print.
 * Nothing here runs in the kernel, so an aggregation is only visible once
 * tracing stops.
 */

/* One collected entry, wide enough for either key or value kind. */
typedef struct map_entry {
  char key[KERNEL_STRING_MAX];
  char value[KERNEL_STRING_MAX];
  uint64_t number; /* the value when it is an int, for sorting */
} map_entry;

/* Formats a bucket bound, using binary suffixes for the large ones. */
static void format_bound(uint64_t value, char *buffer, size_t capacity) {
  static const char suffixes[] = "kMGTP";
  size_t index = 0;

  while (value >= 1024 && (value % 1024) == 0 && index < 5) {
    value /= 1024;
    index++;
  }

  if (index)
    snprintf(buffer, capacity, "%" PRIu64 "%c", value, suffixes[index - 1]);
  else
    snprintf(buffer, capacity, "%" PRIu64, value);
}

void map_print_histogram_label(size_t bucket, char *buffer, size_t capacity) {
  char lower[24], upper[24];

  if (bucket == 0) {
    snprintf(buffer, capacity, "< 0");
    return;
  }

  if (bucket == 1) {
    /* The first bucket holds 0 and 1: 1 + floor(log2(x)) is 1 for both. */
    snprintf(buffer, capacity, "[0, 2)");
    return;
  }

  format_bound((uint64_t)1 << (bucket - 1), lower, sizeof(lower));

  if (bucket >= 64) {
    snprintf(buffer, capacity, "[%s, ...)", lower);
    return;
  }

  format_bound((uint64_t)1 << bucket, upper, sizeof(upper));
  snprintf(buffer, capacity, "[%s, %s)", lower, upper);
}

void map_print_histogram(FILE *stream, const char *name, const uint64_t *counts,
                         size_t buckets) {
  uint64_t max = 0;
  size_t last = 0;
  size_t i;

  for (i = 0; i < buckets; i++) {
    if (!counts[i])
      continue;

    last = i;
    if (counts[i] > max)
      max = counts[i];
  }

  if (max == 0)
    return; /* an empty histogram prints nothing */

  fprintf(stream, "%s:\n", name);

  for (i = 0; i <= last; i++) {
    char label[32];
    int width = 0;

    map_print_histogram_label(i, label, sizeof(label));

    if (counts[i]) {
      /* Round up so a bucket with a single hit still shows a bar. */
      width = (int)((counts[i] * MAP_HIST_BAR_WIDTH + max - 1) / max);
      if (width < 1)
        width = 1;
    }

    fprintf(stream, "%-14s %8" PRIu64 " |", label, counts[i]);
    for (int bar = 0; bar < MAP_HIST_BAR_WIDTH; bar++)
      fputc(bar < width ? '@' : ' ', stream);
    fputs("|\n", stream);
  }

  fputc('\n', stream);
}

/* Reads every entry of one hash or array map. Returns the entry count. */
static size_t collect_entries(const ir_map *map, map_entry **out) {
  char key[KERNEL_STRING_MAX];
  char next[KERNEL_STRING_MAX];
  map_entry *entries = NULL;
  size_t count = 0;
  bool have_key = false;

  if (map->fd < 0)
    return 0;

  memset(key, 0, sizeof(key));

  for (;;) {
    char value[KERNEL_STRING_MAX];

    if (bpf_map_next(map->fd, have_key ? key : NULL, next) != 0)
      break; /* ENOENT: the walk is complete */

    memset(key, 0, sizeof(key));
    memcpy(key, next, map->key_size);
    have_key = true;

    memset(value, 0, sizeof(value));
    if (bpf_map_lookup(map->fd, key, value) != 0)
      continue;

    entries = xreallocarray(entries, count + 1, sizeof(*entries));
    memset(&entries[count], 0, sizeof(entries[count]));
    memcpy(entries[count].key, key,
           map->key_size < sizeof(entries[count].key)
               ? map->key_size
               : sizeof(entries[count].key));
    memcpy(entries[count].value, value,
           map->value_size < sizeof(entries[count].value)
               ? map->value_size
               : sizeof(entries[count].value));
    memcpy(&entries[count].number, value,
           map->value_size < sizeof(uint64_t) ? map->value_size
                                              : sizeof(uint64_t));
    count++;
  }

  *out = entries;
  return count;
}

static bool map_key_is_int(const ir_map *map) {
  return map->decl->aggregation == SEMA_AGG_HIST ||
         map->decl->key.kind == SEMA_TYPE_INT;
}

/* Prints the key part of `name[key]`. */
static void print_key(FILE *stream, const ir_map *map, const map_entry *entry) {
  if (map_key_is_int(map)) {
    uint64_t key = 0;

    memcpy(&key, entry->key, sizeof(key));
    fprintf(stream, "[%" PRIu64 "]", key);
  } else {
    fprintf(stream, "[%s]", entry->key);
  }
}

static int compare_keys(const map_entry *a, const map_entry *b,
                        const ir_map *map);

/*
 * bpftrace orders a counted map by count, most frequent first, and a map the
 * script filled itself by key. Keys are compared as their type, not as bytes:
 * little-endian bytes would put 256 before 1.
 */
static int compare_aggregation(const map_entry *a, const map_entry *b,
                               const ir_map *map) {
  if (a->number != b->number)
    return a->number < b->number ? 1 : -1;

  return compare_keys(a, b, map);
}

static int compare_keys(const map_entry *a, const map_entry *b,
                        const ir_map *map) {
  if (map_key_is_int(map)) {
    uint64_t left = 0, right = 0;

    memcpy(&left, a->key, sizeof(left));
    memcpy(&right, b->key, sizeof(right));
    if (left == right)
      return 0;
    return left < right ? -1 : 1;
  }

  return strcmp(a->key, b->key);
}

/* Insertion sort: a map holds at most a few thousand entries and needs the
 * map's key type, which qsort cannot be given. */
static void sort_entries(map_entry *entries, size_t count, const ir_map *map) {
  bool by_count = map->decl->aggregation == SEMA_AGG_COUNT;
  size_t i;

  for (i = 1; i < count; i++) {
    map_entry current = entries[i];
    size_t j = i;

    while (j > 0) {
      int order = by_count ? compare_aggregation(&current, &entries[j - 1], map)
                           : compare_keys(&current, &entries[j - 1], map);

      if (order >= 0)
        break;

      entries[j] = entries[j - 1];
      j--;
    }

    entries[j] = current;
  }
}

static void print_map(FILE *stream, const ir_map *map) {
  map_entry *entries = NULL;
  size_t count = collect_entries(map, &entries);
  size_t i;

  if (map->decl->aggregation == SEMA_AGG_HIST) {
    uint64_t counts[MAP_HIST_BUCKETS] = {0};

    for (i = 0; i < count; i++) {
      uint64_t bucket = 0;

      memcpy(&bucket, entries[i].key, sizeof(bucket));
      if (bucket < MAP_HIST_BUCKETS)
        counts[bucket] += entries[i].number;
    }

    map_print_histogram(stream, map->decl->name, counts, MAP_HIST_BUCKETS);
    free(entries);
    return;
  }

  if (count == 0) {
    free(entries);
    return;
  }

  sort_entries(entries, count, map);

  for (i = 0; i < count; i++) {
    fprintf(stream, "%s", map->decl->name);
    print_key(stream, map, &entries[i]);

    if (map->decl->value.kind == SEMA_TYPE_STR)
      fprintf(stream, ": %s\n", entries[i].value);
    else
      fprintf(stream, ": %" PRIu64 "\n", entries[i].number);
  }

  fputc('\n', stream);
  free(entries);
}

void map_print_all(FILE *stream, ir_map *const *maps, size_t count) {
  size_t i;

  for (i = 0; i < count; i++) {
    if (maps[i])
      print_map(stream, maps[i]);
  }
}
