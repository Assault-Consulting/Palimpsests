/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0
 *
 * The machine's log, given out over a line of text.
 *
 * A receiver on the other end of a serial port, or of anything that
 * carries bytes both ways, asks for the records from a seq, checks
 * them, and confirms what it took. `palimpsests machine pull` is such a
 * receiver.
 *
 * The exchange is lines of ASCII that begin with "PALA ", so that it
 * can share a port with a console: each side ignores every line that
 * does not begin so. Records travel as hexadecimal.
 *
 *     receiver:  PALA STATUS
 *     device:    PALA STATUS next=N first=N acked=0|1 upto=N retired=N
 *                            not_carried=N stopped=0|1
 *
 *     receiver:  PALA EXPORT <from>
 *     device:    PALA DATA <up to 64 hex digits>     (as many lines as it takes)
 *                PALA END <bytes> <crc32, 8 hex digits> rc=<code>
 *
 *     receiver:  PALA ACK <upto> <record hash, 64 hex digits> <name> <time>
 *     device:    PALA ACKED <upto> rc=<code>
 *
 *     device, to a line it cannot read:  PALA ERR <what>
 *
 * <name> is the receiver's, 1 to 64 of A-Z a-z 0-9 . _ -; <time> is its
 * clock, Unix nanoseconds. The crc32 is that of zlib over the bytes of
 * the export; it catches a line lost on the way, and says nothing about
 * the records, which the receiver checks by their chain.
 *
 * Nothing here authenticates the receiver: whoever can write to the port
 * can confirm. The device compares the hash named with its own, and that
 * is all it can do.
 */
#ifndef PALA_LINK_H
#define PALA_LINK_H

#include "pala_log.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PALA_LINK_LINE 224

typedef struct {
    /* Send bytes to the receiver; 0 on success. May block. */
    int (*write)(void *ctx, const uint8_t *bytes, size_t n);
    void *ctx;
    char line[PALA_LINK_LINE];
    size_t len;
    uint8_t overlong;
} pala_link;

void pala_link_init(pala_link *link, int (*write)(void *ctx, const uint8_t *bytes, size_t n),
                    void *ctx);

/* Give the link what arrived. A complete line that is a request is
 * answered before this returns, through `write`: an export takes as long
 * as the port needs to carry it, and the log takes no record meanwhile.
 * Call it from the task that owns the log: it calls into the log, which
 * is not reentrant. */
void pala_link_feed(pala_link *link, const uint8_t *bytes, size_t n);

#ifdef __cplusplus
}
#endif

#endif
