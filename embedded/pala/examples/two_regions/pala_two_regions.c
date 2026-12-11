/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0 */
#include "pala_two_regions.h"

#include <string.h>

/* About 6 KiB of static memory: the two logs and one to read with. */
static pala_flash logs[2], work;

/* ---- a line of text, built without printf ------------------------------
 * The small C libraries shipped for microcontrollers often print no
 * 64-bit numbers. */

typedef struct {
    char text[160];
    size_t n;
} line;

static void add(line *l, const char *s)
{
    while (*s && l->n < sizeof l->text - 1)
        l->text[l->n++] = *s++;
    l->text[l->n] = 0;
}

static void add_u(line *l, uint64_t v)
{
    char digits[21];
    int i = 20;

    digits[i] = 0;
    do {
        digits[--i] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    add(l, digits + i);
}

static void add_i(line *l, int v)
{
    if (v < 0) {
        add(l, "-");
        add_u(l, (uint64_t)(-(int64_t)v));
    } else {
        add_u(l, (uint64_t)v);
    }
}

static void say(const pala_two_regions *t, line *l)
{
    t->line(t->ctx, l->text);
    l->n = 0;
    l->text[0] = 0;
}

/* ---- records out, as base64 ------------------------------------------- */

typedef struct {
    const pala_two_regions *t;
    uint8_t held[48]; /* 48 bytes are one line of 64 characters */
    size_t n;
    uint32_t total;
} printing;

static void print_held(printing *p)
{
    static const char abc[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    char text[65];
    size_t i, o = 0;

    for (i = 0; i < p->n; i += 3) {
        uint32_t v = (uint32_t)p->held[i] << 16;
        if (i + 1 < p->n)
            v |= (uint32_t)p->held[i + 1] << 8;
        if (i + 2 < p->n)
            v |= p->held[i + 2];
        text[o++] = abc[v >> 18];
        text[o++] = abc[(v >> 12) & 63];
        text[o++] = i + 1 < p->n ? abc[(v >> 6) & 63] : '=';
        text[o++] = i + 2 < p->n ? abc[v & 63] : '=';
    }
    text[o] = 0;
    if (o)
        p->t->line(p->t->ctx, text);
    p->n = 0;
}

static int print_bytes(void *ctx, const uint8_t *b, size_t n)
{
    printing *p = (printing *)ctx;

    p->total += (uint32_t)n;
    while (n) {
        size_t take = sizeof p->held - p->n;
        if (take > n)
            take = n;
        memcpy(p->held + p->n, b, take);
        p->n += take;
        b += take;
        n -= take;
        if (p->n == sizeof p->held)
            print_held(p);
    }
    return 0;
}

/* The records of one region, between two marker lines. */
static void print_region(const pala_two_regions *t, int k)
{
    static const char *const names[2] = {"a", "b"};
    printing p;
    line l;
    int rc;

    memset(&p, 0, sizeof p);
    p.t = t;
    l.n = 0;
    add(&l, "PALA-BEGIN ");
    add(&l, names[k]);
    say(t, &l);
    rc = pala_flash_export(&t->dev[k], print_bytes, &p);
    print_held(&p);
    add(&l, "PALA-END ");
    add(&l, names[k]);
    add(&l, " rc ");
    add_i(&l, rc);
    add(&l, " bytes ");
    add_u(&l, p.total);
    say(t, &l);
}

/* ---- the program ------------------------------------------------------- */

int pala_two_regions_run(const pala_two_regions *t)
{
    static const char *const names[2] = {"a", "b"};
    pala_flash_info info[2];
    uint8_t boot_id[16];
    pala_record r;
    uint32_t written = 0;
    line l;
    int k, use, rc;

    l.n = 0;
    for (k = 0; k < 2; k++) {
        rc = pala_flash_probe(&work, &t->dev[k], &info[k]);
        if (rc == PALA_OK && info[k].records == 0 && !info[k].blank && !info[k].continuing) {
            /* Never used for a log, and not erased: whatever a factory or
             * an earlier program left there. A region that holds records
             * is not erased here. */
            add(&l, "PALA region ");
            add(&l, names[k]);
            add(&l, " holds no log and is not blank: erasing");
            say(t, &l);
            if (t->erase(t->ctx, k) != 0)
                rc = PALA_E_SINK;
            else
                rc = pala_flash_probe(&work, &t->dev[k], &info[k]);
        }
        add(&l, "PALA region ");
        add(&l, names[k]);
        add(&l, " rc ");
        add_i(&l, rc);
        add(&l, " records ");
        add_u(&l, info[k].records);
        add(&l, " first ");
        add_u(&l, info[k].first_seq);
        add(&l, " last ");
        add_u(&l, info[k].last_seq);
        add(&l, " segment ");
        add_u(&l, info[k].segment);
        add(&l, " torn ");
        add_u(&l, info[k].torn_frames);
        add(&l, " bad ");
        add_u(&l, info[k].bad_slots);
        add(&l, " blank ");
        add_u(&l, info[k].blank);
        add(&l, " continuing ");
        add_u(&l, info[k].continuing);
        say(t, &l);
        if (rc != PALA_OK) {
            /* Records that do not pass the checks are left as they are,
             * for someone to look at. */
            add(&l, "PALA region ");
            add(&l, names[k]);
            add(&l, " is refused: stopping");
            say(t, &l);
            return rc;
        }
        print_region(t, k);
    }

    /* The region with the newest records. */
    use = info[1].records && (!info[0].records || info[1].last_seq > info[0].last_seq);
    t->boot_id(t->ctx, boot_id);
    rc = pala_flash_open(&logs[use], &t->dev[use], boot_id, PALA_TIER_A, PALA_TIME_UNKNOWN,
                         t->now_ns(t->ctx), 0);
    add(&l, "PALA open ");
    add(&l, names[use]);
    add(&l, " rc ");
    add_i(&l, rc);
    add(&l, " resumed ");
    add_u(&l, logs[use].resumed);
    add(&l, " found ");
    add_u(&l, logs[use].records);
    say(t, &l);
    /* PALA_E_SPACE: the region has no room even for BOOT. The log goes on
     * in the other region, as it does below when a record does not fit. */
    if (rc != PALA_OK && rc != PALA_E_SPACE)
        return rc;

    memset(&r, 0, sizeof r);
    r.record_type = PALA_RT_EVENT;
    while (t->records == 0 || written < t->records) {
        line body;

        if (rc == PALA_OK) {
            body.n = 0;
            add(&body, "tick ");
            add_u(&body, written);
            r.body = (const uint8_t *)body.text;
            r.body_len = (uint32_t)body.n;
            r.monotonic_ns = t->now_ns(t->ctx);
            rc = pala_flash_write(&logs[use], &r, NULL);
        }
        if (rc == PALA_E_SPACE) {
            pala_flash_info other;

            /* If the other region holds records, they leave the device,
             * here as text to the host, and only then is it erased. If it
             * holds none it is used as it is: what an interrupted move
             * left there is stepped over, and a device that loses power
             * again and again does not erase again and again. */
            rc = pala_flash_probe(&work, &t->dev[!use], &other);
            if (rc == PALA_OK && other.records)
                print_region(t, !use);
            if (rc == PALA_OK && (other.records || !other.clean))
                /* it holds records, or an earlier erase did not finish */
                rc = t->erase(t->ctx, !use) == 0 ? PALA_OK : PALA_E_SINK;
            if (rc == PALA_OK)
                rc = pala_flash_continue(&logs[!use], &t->dev[!use], &logs[use], 0,
                                         t->now_ns(t->ctx), 0);
            if (rc == PALA_E_SPACE && t->erase(t->ctx, !use) == 0)
                /* the remains of earlier attempts filled it */
                rc = pala_flash_continue(&logs[!use], &t->dev[!use], &logs[use], 0,
                                         t->now_ns(t->ctx), 0);
            add(&l, "PALA continue in ");
            add(&l, names[!use]);
            add(&l, " rc ");
            add_i(&l, rc);
            say(t, &l);
            if (rc != PALA_OK)
                return rc;
            use = !use;
            continue;
        }
        if (rc != PALA_OK) {
            add(&l, "PALA write rc ");
            add_i(&l, rc);
            add(&l, ": stopping");
            say(t, &l);
            return rc;
        }
        if (++written % 20 == 0) {
            add(&l, "PALA wrote ");
            add_u(&l, written);
            add(&l, " in ");
            add(&l, names[use]);
            add(&l, " free ");
            add_u(&l, pala_flash_free(&logs[use]));
            say(t, &l);
        }
        t->wait_ms(t->ctx, t->period_ms);
    }
    return PALA_OK;
}
