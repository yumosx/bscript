#ifndef BSCRIPT_MAP_PRINT_H
#define BSCRIPT_MAP_PRINT_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "ir.h"

/*
 * Printing of the maps a program filled. Like bpftrace, the maps are dumped
 * when tracing stops, so an aggregation is not visible until the script ends.
 *
 * A histogram map stores one count per log2 bucket of its key, which is why
 * the rendering, not the kernel, decides what a bucket means.
 */

/* Bucket 0 is "< 0"; buckets 1..64 cover [2^(i-1), 2^i). */
#define MAP_HIST_BUCKETS 65

/*
 * A per-CPU map keeps one value slot per CPU, so a read returns the slots of
 * every CPU back to back and the printer has to combine them. Exposed for
 * tests, which have no kernel to read from.
 */

/* Slot stride of a per-CPU value: the kernel rounds each slot up to 8 bytes. */
size_t map_print_slot_stride(size_t value_size);

/* Sums the per-CPU slots of an integer value. */
uint64_t map_print_reduce_sum(const void *slots, size_t value_size,
                              size_t cpus);

/* Bars are scaled to the fullest bucket. */
#define MAP_HIST_BAR_WIDTH 32

/* Prints every non-empty map, sorted like bpftrace sorts them. */
void map_print_all(FILE *stream, ir_map *const *maps, size_t count);

/* Number of value slots a per-CPU map holds; 1 for a normal map. */
size_t map_print_cpu_slots(const ir_map *map);

/* Renders one histogram; exposed for tests. */
void map_print_histogram(FILE *stream, const char *name, const uint64_t *counts,
                         size_t buckets);

/* Label of one bucket: "< 0", "[0, 2)", "[2, 4)", ... Exposed for tests. */
void map_print_histogram_label(size_t bucket, char *buffer, size_t capacity);

#endif
