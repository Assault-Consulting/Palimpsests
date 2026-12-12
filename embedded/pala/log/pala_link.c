/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0 */
#include "pala_link.h"

#include <string.h>

static const char HEX[] = "0123456789abcdef";

/* ---- writing lines -------------------------------------------------------- */

typedef struct {
    pala_link *link;
    char buf[96];
    size_t n;
    int failed;
} out;

static void flush(out *o)
{
    if (o->n && !o->failed && o->link->write(o->link->ctx, (const uint8_t *)o->buf, o->n) != 0)
        o->failed = 1;
    o->n = 0;
}

static void put_c(out *o, char c)
{
    if (o->n == sizeof o->buf)
        flush(o);
    o->buf[o->n++] = c;
}

static void put_s(out *o, const char *s)
{
    while (*s)
        put_c(o, *s++);
}

static void put_u(out *o, uint64_t v)
{
    char digits[20];
    int n = 0;

    do {
        digits[n++] = (char)('0' + v % 10u);
        v /= 10u;
    } while (v);
    while (n)
        put_c(o, digits[--n]);
}

static void put_rc(out *o, int rc)
{
    put_s(o, " rc=");
    if (rc < 0) {
        put_c(o, '-');
        rc = -rc;
    }
    put_u(o, (uint64_t)rc);
    put_c(o, '\n');
    flush(o);
}

/* ---- reading a request ----------------------------------------------------- */

static int take_u64(const char **p, uint64_t *v)
{
    const char *s = *p;
    uint64_t x = 0;
    int digits = 0;

    while (*s >= '0' && *s <= '9') {
        if (x > (UINT64_MAX - (uint64_t)(*s - '0')) / 10u)
            return 0;
        x = x * 10u + (uint64_t)(*s++ - '0');
        digits++;
    }
    if (!digits || (*s && *s != ' '))
        return 0;
    while (*s == ' ')
        s++;
    *p = s;
    *v = x;
    return 1;
}

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int word(const char **p, const char *w)
{
    size_t n = 0;

    while (w[n] && (*p)[n] == w[n])
        n++;
    if (w[n] || ((*p)[n] && (*p)[n] != ' '))
        return 0;
    *p += n;
    while (**p == ' ')
        (*p)++;
    return 1;
}

/* ---- EXPORT ------------------------------------------------------------------ */

typedef struct {
    out *o;
    uint32_t crc;
    uint64_t bytes;
    unsigned col;
} sending;

static int send_bytes(void *ctx, const uint8_t *p, size_t n)
{
    sending *s = (sending *)ctx;
    size_t i;
    int b;

    for (i = 0; i < n; i++) {
        s->crc ^= p[i];
        for (b = 0; b < 8; b++)
            s->crc = s->crc >> 1 ^ (0xEDB88320u & (0u - (s->crc & 1u)));
        if (s->col == 0)
            put_s(s->o, "PALA DATA ");
        put_c(s->o, HEX[p[i] >> 4]);
        put_c(s->o, HEX[p[i] & 15]);
        if (++s->col == 32) {
            put_c(s->o, '\n');
            s->col = 0;
        }
    }
    s->bytes += n;
    return s->o->failed ? -1 : 0;
}

static void do_export(out *o, uint64_t from)
{
    sending s;
    int rc;

    s.o = o;
    s.crc = 0xFFFFFFFFu;
    s.bytes = 0;
    s.col = 0;
    rc = pala_log_export(from, send_bytes, &s);
    if (s.col)
        put_c(o, '\n');
    s.crc ^= 0xFFFFFFFFu;
    put_s(o, "PALA END ");
    put_u(o, s.bytes);
    put_c(o, ' ');
    for (s.col = 0; s.col < 8; s.col++)
        put_c(o, HEX[s.crc >> (28 - 4 * s.col) & 15u]);
    put_rc(o, rc);
}

/* ---- one line ------------------------------------------------------------------ */

static void err(out *o, const char *what)
{
    put_s(o, "PALA ERR ");
    put_s(o, what);
    put_c(o, '\n');
    flush(o);
}

static void request(pala_link *link, const char *p)
{
    out o;

    o.link = link;
    o.n = 0;
    o.failed = 0;
    if (word(&p, "STATUS") && !*p) {
        pala_log_status st;

        pala_log_get_status(&st);
        put_s(&o, "PALA STATUS next=");
        put_u(&o, st.next_seq);
        put_s(&o, " first=");
        put_u(&o, st.first_seq);
        put_s(&o, " acked=");
        put_u(&o, st.acked);
        put_s(&o, " upto=");
        put_u(&o, st.acked_upto);
        put_s(&o, " retired=");
        put_u(&o, st.retired_total);
        put_s(&o, " not_carried=");
        put_u(&o, st.not_carried_total);
        put_s(&o, " stopped=");
        put_u(&o, st.stopped);
        put_c(&o, '\n');
        flush(&o);
    } else if (word(&p, "EXPORT")) {
        uint64_t from;

        if (!take_u64(&p, &from) || *p) {
            err(&o, "EXPORT takes one number");
            return;
        }
        do_export(&o, from);
    } else if (word(&p, "ACK")) {
        uint64_t upto, when;
        uint8_t head[32];
        char name[65];
        size_t n = 0;
        int i;

        if (!take_u64(&p, &upto)) {
            err(&o, "ACK: no seq");
            return;
        }
        for (i = 0; i < 32; i++) {
            int hi = hex_digit(p[2 * i]), lo = hi < 0 ? -1 : hex_digit(p[2 * i + 1]);

            if (lo < 0) {
                err(&o, "ACK: the hash is 64 hex digits");
                return;
            }
            head[i] = (uint8_t)(hi << 4 | lo);
        }
        p += 64;
        if (*p++ != ' ') {
            err(&o, "ACK: no receiver");
            return;
        }
        while (*p && *p != ' ') {
            char c = *p++;

            if (n == 64 || !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                             (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) {
                err(&o, "ACK: not a receiver's name");
                return;
            }
            name[n++] = c;
        }
        name[n] = 0;
        while (*p == ' ')
            p++;
        if (!n || !take_u64(&p, &when) || *p || when > (uint64_t)INT64_MAX) {
            err(&o, "ACK: no time");
            return;
        }
        i = pala_log_ack(upto, head, name, (int64_t)when);
        put_s(&o, "PALA ACKED ");
        put_u(&o, upto);
        put_rc(&o, i);
    } else {
        err(&o, "not a request");
    }
}

void pala_link_init(pala_link *link, int (*write)(void *ctx, const uint8_t *bytes, size_t n),
                    void *ctx)
{
    memset(link, 0, sizeof *link);
    link->write = write;
    link->ctx = ctx;
}

void pala_link_feed(pala_link *link, const uint8_t *bytes, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++) {
        char c = (char)bytes[i];

        if (c == '\r')
            continue;
        if (c != '\n') {
            if (link->len == sizeof link->line - 1)
                link->overlong = 1; /* not one of ours: none is this long */
            else
                link->line[link->len++] = c;
            continue;
        }
        link->line[link->len] = 0;
        if (!link->overlong && link->len >= 5 && memcmp(link->line, "PALA ", 5) == 0)
            request(link, link->line + 5);
        link->len = 0;
        link->overlong = 0;
    }
}
