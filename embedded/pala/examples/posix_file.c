/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0
 *
 * The smallest complete use: a new chain in a file, three records.
 *   cc -std=c99 -I../include posix_file.c ../src/pala_core.c -o posix_file
 *   ./posix_file demo.pala && palimpsests pala verify demo.pala
 */
#include "pala_core.h"

#include <stdio.h>
#include <string.h>

static int to_file(void *ctx, const uint8_t *p, size_t n)
{
    FILE *f = (FILE *)ctx;
    /* A device port also makes the bytes durable here before returning. */
    return fwrite(p, 1, n, f) == n && fflush(f) == 0 ? 0 : -1;
}

int main(int argc, char **argv)
{
    static const uint8_t body[] = "valve 3 closed";
    /* On a device: 16 bytes from the hardware random generator, new at
     * every power-up. A constant is for this example only. */
    static const uint8_t boot_id[16] = {0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
                                        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef};
    uint8_t scratch[PALA_FIXED_HEADER_LEN];
    pala_writer w;
    pala_record r;
    FILE *f;

    if (argc != 2 || !(f = fopen(argv[1], "wb")))
        return 2;
    if (pala_writer_begin(&w, to_file, f, scratch, sizeof scratch, boot_id,
                          PALA_TIER_A, PALA_TIME_UNKNOWN) != PALA_OK)
        return 1;

    memset(&r, 0, sizeof r);
    r.record_type = PALA_RT_GENESIS;
    r.monotonic_ns = 1;
    if (pala_write(&w, &r, NULL) != PALA_OK)
        return 1;

    r.record_type = PALA_RT_EVENT;
    r.monotonic_ns = 2;
    r.body = body;
    r.body_len = sizeof body - 1;
    if (pala_write(&w, &r, NULL) != PALA_OK)
        return 1;

    r.monotonic_ns = 3;
    if (pala_write(&w, &r, NULL) != PALA_OK)
        return 1;

    /* What must survive a power loss to continue this chain: w.seq - 1
     * and w.head. Keep them where the records are kept. */
    return fclose(f) == 0 ? 0 : 1;
}
