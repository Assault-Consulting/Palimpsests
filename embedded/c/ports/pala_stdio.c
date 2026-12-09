/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0 */
#include "pala_stdio.h"

#include <string.h>
#include <unistd.h>

static int read_at(void *ctx, uint64_t off, uint8_t *buf, size_t n)
{
    FILE *f = (FILE *)ctx;
    if (fseek(f, (long)off, SEEK_SET) != 0)
        return -1;
    return fread(buf, 1, n, f) == n ? 0 : -1;
}

static int append(void *ctx, const uint8_t *p, size_t n)
{
    return fwrite(p, 1, n, (FILE *)ctx) == n ? 0 : -1;
}

/* What was written is where a loss of power will not take it. */
static int make_durable(FILE *f)
{
    if (fflush(f) != 0)
        return -1;
    return fsync(fileno(f));
}

static int cut_to(FILE *f, uint64_t length)
{
    if (fflush(f) != 0 || ftruncate(fileno(f), (off_t)length) != 0)
        return -1;
    if (fsync(fileno(f)) != 0)
        return -1;
    return fseek(f, 0, SEEK_END);
}

int pala_file_open(pala_file *pf, const char *path, const uint8_t boot_id[16],
                   uint8_t tier, uint8_t time_trust, uint64_t monotonic_ns,
                   int64_t wall_clock_ns)
{
    pala_record first;
    long size;
    int rc;

    if (!pf || !path || !boot_id)
        return PALA_E_ARG;
    memset(pf, 0, sizeof *pf);
    pf->f = fopen(path, "rb+");
    if (!pf->f)
        pf->f = fopen(path, "wb+");
    if (!pf->f)
        return PALA_E_SINK;
    if (fseek(pf->f, 0, SEEK_END) != 0 || (size = ftell(pf->f)) < 0) {
        fclose(pf->f);
        return PALA_E_SINK;
    }

    rc = pala_recover(read_at, pf->f, (uint64_t)size, pf->scratch, sizeof pf->scratch, NULL,
                      &pf->found);
    if (rc == PALA_OK && (!pf->found.chain_ok || pf->found.unparseable))
        rc = PALA_E_RULE;
    if (rc != PALA_OK) {
        fclose(pf->f);
        pf->f = NULL;
        return rc;
    }
    if (pf->found.valid_bytes != (uint64_t)size) {
        if (cut_to(pf->f, pf->found.valid_bytes) != 0) {
            fclose(pf->f);
            pf->f = NULL;
            return PALA_E_SINK;
        }
        pf->cut_tail = 1;
    }
    if (fseek(pf->f, 0, SEEK_END) != 0) {
        fclose(pf->f);
        pf->f = NULL;
        return PALA_E_SINK;
    }

    memset(&first, 0, sizeof first);
    first.monotonic_ns = monotonic_ns;
    first.wall_clock_ns = wall_clock_ns;
    if (pf->found.count == 0) {
        rc = pala_writer_begin(&pf->writer, append, pf->f, pf->scratch, sizeof pf->scratch,
                               boot_id, tier, time_trust);
        first.record_type = PALA_RT_GENESIS;
    } else {
        rc = pala_writer_resume(&pf->writer, append, pf->f, pf->scratch, sizeof pf->scratch,
                                pf->found.last_seq, pf->found.head, boot_id, tier,
                                time_trust);
        first.record_type = PALA_RT_BOOT;
        pf->resumed = 1;
    }
    if (rc == PALA_OK)
        rc = pala_file_write(pf, &first, NULL);
    if (rc != PALA_OK) {
        fclose(pf->f);
        pf->f = NULL;
    }
    return rc;
}

int pala_file_write(pala_file *pf, const pala_record *r, uint8_t record_hash_out[32])
{
    long before;
    int rc;

    if (!pf || !pf->f)
        return PALA_E_ARG;
    if (fseek(pf->f, 0, SEEK_END) != 0 || (before = ftell(pf->f)) < 0)
        return PALA_E_SINK;
    rc = pala_write(&pf->writer, r, record_hash_out);
    if (rc == PALA_OK && make_durable(pf->f) != 0) {
        /* The writer has moved on to the next seq, and the record may not
         * be on storage. What is known is only what a reopening finds:
         * stop here, so that nothing is appended after a doubt. */
        fclose(pf->f);
        pf->f = NULL;
        return PALA_E_SINK;
    }
    if (rc == PALA_E_SINK)
        (void)cut_to(pf->f, (uint64_t)before);
    return rc;
}

int pala_file_close(pala_file *pf)
{
    int rc;

    if (!pf || !pf->f)
        return PALA_E_ARG;
    rc = make_durable(pf->f);
    if (fclose(pf->f) != 0)
        rc = -1;
    pf->f = NULL;
    return rc == 0 ? PALA_OK : PALA_E_SINK;
}
