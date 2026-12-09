/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0
 *
 * A storage port over the C file interface with POSIX fsync and
 * ftruncate: a log in one file. It serves a Linux computer, and a
 * microcontroller whose SDK mounts its flash file system behind the same
 * calls.
 */
#ifndef PALA_STDIO_H
#define PALA_STDIO_H

#include <stdio.h>

#include "pala_core.h"

#define PALA_STDIO_SCRATCH 1024 /* the largest header this port reads or writes */

typedef struct {
    FILE *f;
    pala_writer writer;
    pala_recovery found; /* what was on storage when the log was opened */
    uint8_t resumed;     /* 1: an existing chain was continued with BOOT */
    uint8_t cut_tail;    /* 1: an incomplete last record was cut away */
    uint8_t scratch[PALA_STDIO_SCRATCH];
} pala_file;

/* Open the log at path, creating it if it is not there.
 *
 * A new log gets GENESIS. An existing one is walked from the start; an
 * incomplete last record is cut away; and the chain is continued with
 * BOOT. boot_id is 16 random bytes, new at every power-up. monotonic_ns
 * and wall_clock_ns are for that first record.
 *
 * PALA_E_RULE: the records on storage do not pass section 7.1, or the
 * file holds something after them that is not a record. The log
 * is left exactly as it was found and is not written to: continuing a
 * broken chain would bury the break under new records. */
int pala_file_open(pala_file *pf, const char *path, const uint8_t boot_id[16],
                   uint8_t assurance_tier, uint8_t time_trust, uint64_t monotonic_ns,
                   int64_t wall_clock_ns);

/* One record, on stable storage when this returns PALA_OK. After
 * PALA_E_SINK the file is cut back to the last complete record. */
int pala_file_write(pala_file *pf, const pala_record *r, uint8_t record_hash_out[32]);

int pala_file_close(pala_file *pf);

#endif
