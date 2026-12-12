/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0 */
#include "pala_log.h"

#include <string.h>

#define BODY_MAX 400u   /* the largest body this layer writes, or carries over */
#define CARRY_HDR 256u  /* the largest header of a record that is carried over */
#define OUT_MAX (16u + CARRY_HDR + BODY_MAX)
#define SEEN_MAX 48u    /* records carried into one region that are remembered */

#define CLASS_NOTE 0
#define CLASS_DECISION 1
#define CLASS_OTHER 2

static const uint8_t ROLE_CONTROLLER[] = {'c', 'o', 'n', 't', 'r', 'o', 'l', 'l', 'e', 'r'};
static const uint8_t ROLE_NATIVE[] = {'n', 'a', 't', 'i', 'v', 'e'};

typedef struct {
    uint8_t have, have_image, have_config;
    char version[65];
    uint8_t image[32], config[32];
} sw_state;

static struct {
    const pala_log_config *cfg;
    pala_flash logs[2], work;
    int use;
    uint8_t started, stopped, acked;
    uint8_t unopened; /* full at power-up and nothing may be erased: no record of it yet */
    uint64_t acked_upto;
    uint64_t region_first[2]; /* the seq of the first record of each region */
    uint8_t quiet_move;       /* the caller records the software itself */
    /* A region made room and the record of it found no room of its own:
     * it is owed, and is the first thing written in the region after. */
    uint8_t owed, owed_range;
    uint64_t owed_from, owed_to;
    uint64_t retired_total;
    uint32_t not_carried_total;
    uint32_t lost[3];
    uint64_t lost_since_ns;
    uint32_t note_bytes; /* frames of notes in the region in use */
    uint32_t keep_bytes; /* room kept in a region for records carried over */
    uint32_t retired_frame;
    sw_state now, last;
    uint8_t hdr[PALA_FLASH_SCRATCH];
    uint8_t body[BODY_MAX];
    uint8_t pend[BODY_MAX]; /* the body of the caller's record */
    uint8_t out[OUT_MAX];   /* the body of a record of this layer's own */
} L;

/* ---- small things ------------------------------------------------------- */

static uint64_t rd(const uint8_t *p, int n)
{
    uint64_t v = 0;
    while (n--)
        v = v << 8 | p[n];
    return v;
}

static size_t text_len(const char *s)
{
    size_t n = 0;

    while (s[n])
        n++;
    return n;
}

static size_t clip(const char *s, size_t max)
{
    size_t n = text_len(s);

    if (n > max) {
        n = max;
        while (n && ((uint8_t)s[n] & 0xC0u) == 0x80u)
            n--; /* not in the middle of a character */
    }
    return n;
}

/* ---- building a body ---------------------------------------------------- */

typedef struct {
    uint8_t *p;
    size_t cap, n;
    int bad;
} bb;

static void put(bb *b, uint16_t type, const void *v, size_t len)
{
    if (b->bad || len > 0xFFFFu || b->cap - b->n < 4u + len) {
        b->bad = 1;
        return;
    }
    b->p[b->n] = (uint8_t)type;
    b->p[b->n + 1] = (uint8_t)(type >> 8);
    b->p[b->n + 2] = (uint8_t)len;
    b->p[b->n + 3] = (uint8_t)(len >> 8);
    if (len)
        memcpy(b->p + b->n + 4, v, len);
    b->n += 4u + len;
}

static void put_u(bb *b, uint16_t type, uint64_t v, int bytes)
{
    uint8_t le[8];
    int i;

    for (i = 0; i < bytes; i++)
        le[i] = (uint8_t)(v >> (8 * i));
    put(b, type, le, (size_t)bytes);
}

static void put_text(bb *b, uint16_t type, const char *s, size_t max)
{
    if (s)
        put(b, type, s, clip(s, max));
}

static void begin_in(bb *b, uint8_t *buf, size_t cap, uint16_t kind)
{
    b->p = buf;
    b->cap = cap;
    b->n = 0;
    b->bad = 0;
    put_u(b, PALA_MCH_T_KIND, kind, 2);
}

static void begin(bb *b, uint16_t kind)
{
    begin_in(b, L.pend, sizeof L.pend, kind);
}

static void begin_own(bb *b, uint16_t kind)
{
    begin_in(b, L.out, sizeof L.out, kind);
}

static int name_ok(const char *s)
{
    size_t i;

    if (!s || s[0] < 'a' || s[0] > 'z')
        return 0;
    for (i = 0; s[i]; i++)
        if (i >= 31 || !((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= '0' && s[i] <= '9') ||
                         s[i] == '_'))
            return 0;
    return 1;
}

/* One named value: type, length of the name, the name, the value. */
static void put_field(bb *b, const pala_field *f)
{
    uint8_t v[2 + 31 + 120];
    size_t n, len;
    int i;

    if (!f || !name_ok(f->name)) {
        b->bad = 1;
        return;
    }
    n = text_len(f->name);
    v[0] = f->type;
    v[1] = (uint8_t)n;
    memcpy(v + 2, f->name, n);
    n += 2;
    switch (f->type) {
    case PALA_F_INT:
    case PALA_F_UINT:
        for (i = 0; i < 8; i++)
            v[n + (size_t)i] = (uint8_t)((f->type == PALA_F_INT ? (uint64_t)f->i : f->u) >> (8 * i));
        n += 8;
        break;
    case PALA_F_BOOL:
        v[n++] = f->i ? 1 : 0;
        break;
    case PALA_F_TEXT:
        len = f->p ? clip((const char *)f->p, 120) : 0;
        if (len)
            memcpy(v + n, f->p, len);
        n += len;
        break;
    case PALA_F_BYTES:
        if (f->n > 64 || (f->n && !f->p)) {
            b->bad = 1;
            return;
        }
        if (f->n)
            memcpy(v + n, f->p, f->n);
        n += f->n;
        break;
    default:
        b->bad = 1;
        return;
    }
    put(b, PALA_MCH_T_FIELD, v, n);
}

/* ---- reading records back ------------------------------------------------
 * A region is read through the flash port's export, which gives the
 * records as a stream; this takes the stream apart again. */

typedef int (*on_record)(void *ctx, size_t hlen, uint32_t blen);

typedef struct {
    on_record each; /* the header is in L.hdr, the body's first BODY_MAX bytes in L.body */
    void *ctx;
    pala_sink pass; /* records with seq >= pass_from go here whole */
    void *pass_ctx;
    uint64_t pass_from;
    size_t got, hlen;
    uint32_t blen;
    uint8_t passing;
} reading;

static int feed(void *ctx, const uint8_t *p, size_t n)
{
    reading *r = (reading *)ctx;

    while (n) {
        size_t take;

        if (r->got < PALA_FIXED_HEADER_LEN || r->got < r->hlen) {
            size_t want = r->got < PALA_FIXED_HEADER_LEN ? PALA_FIXED_HEADER_LEN : r->hlen;

            take = want - r->got < n ? want - r->got : n;
            memcpy(L.hdr + r->got, p, take);
            r->got += take;
            p += take;
            n -= take;
            if (r->got == PALA_FIXED_HEADER_LEN && r->hlen == 0) {
                if (pala_record_extent(L.hdr, &r->hlen, &r->blen) != PALA_OK ||
                    r->hlen > sizeof L.hdr)
                    return -1;
            }
            if (r->got == r->hlen) {
                r->passing = r->pass && rd(L.hdr + 12, 8) >= r->pass_from;
                if (r->passing && r->pass(r->pass_ctx, L.hdr, r->hlen) != 0)
                    return -1;
            } else {
                continue;
            }
        } else {
            size_t at = r->got - r->hlen;

            take = r->blen - at < n ? r->blen - at : n;
            if (r->passing && r->pass(r->pass_ctx, p, take) != 0)
                return -1;
            if (at < BODY_MAX)
                memcpy(L.body + at, p, take < BODY_MAX - at ? take : BODY_MAX - at);
            r->got += take;
            p += take;
            n -= take;
        }
        if (r->got == r->hlen + r->blen) {
            if (r->each) {
                int rc = r->each(r->ctx, r->hlen, r->blen);
                if (rc != 0)
                    return rc;
            }
            r->got = 0;
            r->hlen = 0;
        }
    }
    return 0;
}

static int read_region(int which, on_record each, void *ctx, pala_sink pass, void *pass_ctx,
                       uint64_t from)
{
    reading r;

    memset(&r, 0, sizeof r);
    r.each = each;
    r.ctx = ctx;
    r.pass = pass;
    r.pass_ctx = pass_ctx;
    r.pass_from = from;
    return pala_flash_export(&L.cfg->region[which], feed, &r);
}

/* The first value with this tag in a body of this profile. */
static const uint8_t *find(const uint8_t *body, uint32_t len, uint16_t type, uint16_t *vlen)
{
    uint32_t at = 0;

    while (len - at >= 4u) {
        uint16_t t = (uint16_t)(body[at] | body[at + 1] << 8);
        uint16_t l = (uint16_t)(body[at + 2] | body[at + 3] << 8);

        if (l > len - at - 4u)
            return NULL;
        if (t == type) {
            *vlen = l;
            return body + at + 4;
        }
        at += 4u + l;
    }
    return NULL;
}

/* The kind of the record just read, or 0 when it is not one of this
 * profile's or its body did not fit. */
static unsigned kind_of(uint32_t blen)
{
    uint16_t type = (uint16_t)(L.hdr[8] | L.hdr[9] << 8);

    if ((type != PALA_RT_EVENT && type != PALA_RT_SAFETY) || blen < 6 || blen > BODY_MAX ||
        rd(L.hdr + 116, 4) != 0 /* key_id: cleartext */ ||
        rd(L.body, 2) != PALA_MCH_T_KIND || rd(L.body + 2, 2) != 2)
        return 0;
    return (unsigned)rd(L.body + 4, 2);
}

/* ---- what a power-up finds ---------------------------------------------- */

static int recover_one(void *ctx, size_t hlen, uint32_t blen)
{
    unsigned kind = kind_of(blen);
    const uint8_t *v;
    uint16_t n;

    (void)hlen;
    if (kind == PALA_MCH_SOFTWARE_STATE) {
        memset(&L.last, 0, sizeof L.last);
        L.last.have = 1;
        if ((v = find(L.body, blen, PALA_MCH_T_VERSION, &n)) != NULL && n < sizeof L.last.version)
            memcpy(L.last.version, v, n);
        if ((v = find(L.body, blen, PALA_MCH_T_IMAGE_DIGEST, &n)) != NULL && n == 32) {
            memcpy(L.last.image, v, 32);
            L.last.have_image = 1;
        }
        if ((v = find(L.body, blen, PALA_MCH_T_CONFIG_DIGEST, &n)) != NULL && n == 32) {
            memcpy(L.last.config, v, 32);
            L.last.have_config = 1;
        }
    } else if (kind == PALA_MCH_CONFIG_CHANGED) {
        /* the settings as last replaced while the machine ran */
        if ((v = find(L.body, blen, PALA_MCH_T_CONFIG_DIGEST, &n)) != NULL && n == 32 &&
            L.last.have) {
            memcpy(L.last.config, v, 32);
            L.last.have_config = 1;
        }
    } else if (kind == PALA_MCH_EXPORT_ACK) {
        if ((v = find(L.body, blen, PALA_MCH_T_EXPORT_UPTO, &n)) != NULL && n == 8) {
            L.acked = 1;
            L.acked_upto = rd(v, 8);
        }
    } else if (kind == PALA_MCH_RETIRED) {
        if ((v = find(L.body, blen, PALA_MCH_T_RETIRED_TOTAL, &n)) != NULL && n == 8)
            L.retired_total = rd(v, 8);
        if ((v = find(L.body, blen, PALA_MCH_T_NOT_CARRIED_TOTAL, &n)) != NULL && n == 4)
            L.not_carried_total = (uint32_t)rd(v, 4);
    } else if (kind == PALA_MCH_NOTE && ctx) {
        /* a note in the region in use counts against the notes' share */
        L.note_bytes += pala_flash_frame_size(L.cfg->region[L.use].unit, (uint32_t)hlen + blen);
    }
    return 0;
}

/* ---- writing ------------------------------------------------------------- */

static int write_record(uint16_t type, const uint8_t *role, size_t role_len, const uint8_t *body,
                        size_t len, uint32_t keep)
{
    pala_flash *pf = &L.logs[L.use];
    pala_record r;
    pala_tlv origin;
    int rc;

    origin.type = 0x0001; /* ORIGIN_ROLE */
    origin.len = (uint16_t)role_len;
    origin.value = role;
    memset(&r, 0, sizeof r);
    r.record_type = type;
    r.monotonic_ns = L.cfg->now_ns(L.cfg->ctx);
    r.tlvs = &origin;
    r.tlv_count = 1;
    r.body = body;
    r.body_len = (uint32_t)len;
    pf->keep = keep;
    rc = pala_flash_write(pf, &r, NULL);
    pf->keep = L.keep_bytes;
    return rc;
}

/* That records were erased is said in the region that stays, before the
 * erasure, in the last room there is: the room kept for the records of
 * power-ups if need be. A region with no room at all owes the record. */
static int write_retired(int range, uint64_t from, uint64_t to, const char *why)
{
    pala_flash *pf = &L.logs[L.use];
    int rc;
    bb b;

    begin_own(&b, PALA_MCH_RETIRED);
    if (range) {
        put_u(&b, PALA_MCH_T_RETIRED_FROM, from, 8);
        put_u(&b, PALA_MCH_T_RETIRED_TO, to, 8);
    }
    if (why)
        put(&b, PALA_MCH_T_DETAIL, why, text_len(why));
    put_u(&b, PALA_MCH_T_RETIRED_TOTAL, L.retired_total, 8);
    put_u(&b, PALA_MCH_T_NOT_CARRIED_TOTAL, L.not_carried_total, 4);
    rc = write_record(PALA_RT_EVENT, ROLE_NATIVE, sizeof ROLE_NATIVE, L.out, b.n, 0);
    if (rc == PALA_E_SPACE) {
        pf->unreserved = 1;
        rc = write_record(PALA_RT_EVENT, ROLE_NATIVE, sizeof ROLE_NATIVE, L.out, b.n, 0);
        pf->unreserved = 0;
    }
    return rc;
}

/* Records that were lost go on the record before the next one that is
 * not: how many, of which class, over how long. */
static int say_lost(void)
{
    int c;

    for (c = 0; c < 3; c++) {
        pala_flash *pf = &L.logs[L.use];
        uint64_t now = L.cfg->now_ns(L.cfg->ctx);
        uint8_t klass[2], count[4], window[8];
        pala_tlv t[3];
        pala_record r;
        int i, rc;

        if (!L.lost[c])
            continue;
        klass[0] = (uint8_t)(c == CLASS_NOTE ? PALA_MCH_SHED_NOTE
                             : c == CLASS_DECISION ? PALA_MCH_SHED_DECISION
                                                   : PALA_MCH_SHED_OTHER);
        klass[1] = 0;
        for (i = 0; i < 4; i++)
            count[i] = (uint8_t)(L.lost[c] >> (8 * i));
        for (i = 0; i < 8; i++)
            window[i] = (uint8_t)((now - L.lost_since_ns) >> (8 * i));
        t[0].type = 0x0020; /* SHED_CLASS */
        t[0].len = 2;
        t[0].value = klass;
        t[1].type = 0x0021; /* SHED_COUNT */
        t[1].len = 4;
        t[1].value = count;
        t[2].type = 0x0022; /* SHED_WINDOW_NS */
        t[2].len = 8;
        t[2].value = window;
        memset(&r, 0, sizeof r);
        r.record_type = PALA_RT_SHED;
        r.monotonic_ns = now;
        r.tlvs = t;
        r.tlv_count = 3;
        rc = pala_flash_write(pf, &r, NULL);
        if (rc != PALA_OK)
            return rc;
        L.lost[c] = 0;
    }
    return PALA_OK;
}

static void lose(int klass)
{
    if (!L.lost[0] && !L.lost[1] && !L.lost[2])
        L.lost_since_ns = L.cfg->now_ns(L.cfg->ctx);
    if (L.lost[klass] != 0xFFFFFFFFu)
        L.lost[klass]++;
}

/* ---- making room ---------------------------------------------------------- */

typedef struct {
    /* seq of the originals already carried into the region in use. Past
     * SEEN_MAX they are not remembered, and a move that a power loss
     * interrupted may then carry such a record a second time. */
    uint64_t seen[SEEN_MAX];
    size_t n_seen;
    uint64_t from, to;       /* the range about to be retired */
    uint8_t already;         /* that range is recorded as retired */
    uint8_t any;             /* the region holds a record of the totals */
    uint32_t not_carried;
} retiring;

static uint64_t original_seq(unsigned kind, uint32_t blen, const uint8_t **oh, uint16_t *ohl,
                             const uint8_t **ob, uint16_t *obl)
{
    if (kind == PALA_MCH_CARRIED) {
        *oh = find(L.body, blen, PALA_MCH_T_ORIG_HEADER, ohl);
        *ob = find(L.body, blen, PALA_MCH_T_ORIG_BODY, obl);
        if (!*oh || *ohl < PALA_FIXED_HEADER_LEN)
            return UINT64_MAX;
        if (!*ob)
            *obl = 0;
        return rd(*oh + 12, 8);
    }
    return rd(L.hdr + 12, 8);
}

/* What the region in use already says about the move in hand: after a
 * power loss in the middle of it, nothing is carried or counted twice. */
static int look_in_use(void *ctx, size_t hlen, uint32_t blen)
{
    retiring *t = (retiring *)ctx;
    unsigned kind = kind_of(blen);
    const uint8_t *oh, *ob, *v;
    uint16_t ohl, obl, n;

    (void)hlen;
    if (kind == PALA_MCH_CARRIED) {
        uint64_t seq = original_seq(kind, blen, &oh, &ohl, &ob, &obl);
        if (t->n_seen < SEEN_MAX)
            t->seen[t->n_seen++] = seq;
    } else if (kind == PALA_MCH_RETIRED) {
        const uint8_t *to = find(L.body, blen, PALA_MCH_T_RETIRED_TO, &n);
        v = find(L.body, blen, PALA_MCH_T_RETIRED_FROM, &n);
        t->any = 1;
        if (v && to && rd(v, 8) == t->from && rd(to, 8) == t->to)
            t->already = 1;
    }
    return 0;
}

static int carry_one(void *ctx, size_t hlen, uint32_t blen)
{
    retiring *t = (retiring *)ctx;
    unsigned kind = kind_of(blen);
    const uint8_t *oh = L.hdr, *ob = L.body;
    uint16_t ohl = (uint16_t)hlen, obl = (uint16_t)blen;
    uint64_t seq;
    size_t i;
    bb b;

    if (kind != PALA_MCH_SOFTWARE_CHANGED && kind != PALA_MCH_CONFIG_CHANGED &&
        kind != PALA_MCH_INTERVENTION && kind != PALA_MCH_EXPORT_ACK && kind != PALA_MCH_CARRIED)
        return 0;
    seq = original_seq(kind, blen, &oh, &ohl, &ob, &obl);
    for (i = 0; i < t->n_seen; i++)
        if (t->seen[i] == seq)
            return 0;
    if (seq == UINT64_MAX || ohl > CARRY_HDR) {
        t->not_carried++;
        return 0;
    }
    /* A receiver that confirmed the record holds it. */
    if (L.acked && seq <= L.acked_upto)
        return 0;
    /* Of the confirmations only the last one says anything still. */
    if (obl >= 6 && rd(ob, 2) == PALA_MCH_T_KIND && rd(ob + 4, 2) == PALA_MCH_EXPORT_ACK) {
        uint16_t n;
        const uint8_t *v = find(ob, obl, PALA_MCH_T_EXPORT_UPTO, &n);

        if (!v || n != 8 || !L.acked || rd(v, 8) != L.acked_upto)
            return 0;
    }
    /* The original, header and body as they were: whoever reads the copy
     * can take its hash and compare its body with the digest in it. */
    begin_own(&b, PALA_MCH_CARRIED);
    put(&b, PALA_MCH_T_ORIG_HEADER, oh, ohl);
    put(&b, PALA_MCH_T_ORIG_BODY, ob, obl);
    if (b.bad || write_record(PALA_RT_EVENT, ROLE_NATIVE, sizeof ROLE_NATIVE, L.out, b.n,
                              L.retired_frame) != PALA_OK)
        t->not_carried++;
    return 0;
}

/* The other region holds records no receiver has confirmed, and it is
 * about to make room. What must outlive it is copied into the region in
 * use, and that it was erased is recorded there, before it is erased. */
static retiring T; /* too large for a small stack */

static int retire(int other, const pala_flash_info *oi)
{
    /* What a receiver confirmed is not lost with the region: the record
     * and the count are of the records after that. */
    uint64_t from = L.acked && L.acked_upto >= oi->first_seq ? L.acked_upto + 1 : oi->first_seq;
    uint64_t count = oi->last_seq - from + 1;
    int rc;

    if (L.owed && L.owed_range && L.owed_from == from && L.owed_to == oi->last_seq)
        return PALA_OK; /* an earlier attempt of this move did it */
    memset(&T, 0, sizeof T);
    T.from = from;
    T.to = oi->last_seq;
    rc = read_region(L.use, look_in_use, &T, NULL, NULL, 0);
    if (rc != PALA_OK)
        return PALA_E_SINK;
    if (T.already)
        return PALA_OK;
    rc = read_region(other, carry_one, &T, NULL, NULL, 0);
    if (rc != PALA_OK)
        return PALA_E_SINK;
    L.retired_total += count;
    L.not_carried_total += T.not_carried;
    rc = write_retired(1, T.from, T.to, NULL);
    if (rc == PALA_E_SPACE) {
        L.owed = L.owed_range = 1;
        L.owed_from = T.from;
        L.owed_to = T.to;
        rc = PALA_OK;
    } else if (rc != PALA_OK) {
        /* not recorded and not erased: a later attempt counts it afresh */
        L.retired_total -= count;
        L.not_carried_total -= T.not_carried;
    }
    return rc;
}

/* A region that does not pass its checks makes room too: nothing can be
 * carried out of it, and to stay stopped on its account would serve no
 * one. That it went, and why, is recorded; what it held is not known. */
static const char UNREAD[] = "the region did not pass its checks";

static int retire_unread(void)
{
    int rc;

    if (L.owed)
        return PALA_OK;
    rc = write_retired(0, 0, 0, UNREAD);
    if (rc == PALA_E_SPACE) {
        L.owed = 1;
        L.owed_range = 0;
        rc = PALA_OK;
    }
    return rc;
}

/* A region a receiver has confirmed makes room without a record. If the
 * totals of what was ever erased unconfirmed are written nowhere but in
 * it, they are written again first. */
static int keep_totals(void)
{
    int rc;

    if ((!L.retired_total && !L.not_carried_total) || L.owed)
        return PALA_OK;
    memset(&T, 0, sizeof T);
    T.from = T.to = UINT64_MAX;
    if (read_region(L.use, look_in_use, &T, NULL, NULL, 0) != PALA_OK)
        return PALA_E_SINK;
    if (T.any)
        return PALA_OK;
    rc = write_retired(0, 0, 0, NULL);
    if (rc == PALA_E_SPACE) {
        L.owed = 1;
        L.owed_range = 0;
        rc = PALA_OK;
    }
    return rc;
}

static void put_state(bb *b, const sw_state *s, int prev);

static int move(void)
{
    const pala_log_config *c = L.cfg;
    int other = !L.use, rc, must_erase;
    pala_flash_info oi;

    rc = pala_flash_probe(&L.work, &c->region[other], &oi);
    if (rc == PALA_E_SINK)
        return rc;
    if (rc != PALA_OK || (oi.records && !(L.acked && oi.last_seq <= L.acked_upto))) {
        /* It holds what no receiver has confirmed. A log told to stop
         * stops; but a region it cannot read it cannot give out either,
         * and once a receiver has been and taken what there is, that
         * region goes. */
        if (c->when_full == PALA_LOG_STOP &&
            !(rc != PALA_OK && L.acked && L.acked_upto >= L.region_first[L.use])) {
            L.stopped = 1;
            return PALA_E_SPACE;
        }
        rc = rc != PALA_OK ? retire_unread() : retire(other, &oi);
        if (rc != PALA_OK)
            return rc;
        must_erase = 1;
    } else {
        must_erase = oi.records || !oi.clean; /* confirmed, or an erase that did not finish */
        if (oi.records && (rc = keep_totals()) != PALA_OK)
            return rc;
    }
    if (must_erase && c->erase(c->ctx, other) != 0)
        return PALA_E_SINK;
    L.region_first[other] = L.logs[L.use].writer.seq;
    rc = pala_flash_continue(&L.logs[other], &c->region[other], &L.logs[L.use], c->retention_s,
                             c->now_ns(c->ctx), 0);
    if ((rc == PALA_E_SPACE || rc == PALA_E_RULE) && !must_erase) {
        /* what earlier attempts left there has filled it */
        if (c->erase(c->ctx, other) != 0)
            return PALA_E_SINK;
        rc = pala_flash_continue(&L.logs[other], &c->region[other], &L.logs[L.use],
                                 c->retention_s, c->now_ns(c->ctx), 0);
    }
    if (rc != PALA_OK)
        return rc;
    L.use = other;
    L.logs[L.use].keep = L.keep_bytes;
    L.note_bytes = 0;
    if (L.owed && write_retired(L.owed_range, L.owed_from, L.owed_to, NULL) == PALA_OK)
        L.owed = 0;
    if (!L.quiet_move) {
        /* Each region says what software wrote it, so that the answer
         * does not go with the region before. */
        bb b;

        begin_own(&b, PALA_MCH_SOFTWARE_STATE);
        put_text(&b, PALA_MCH_T_NAME, c->software, 64);
        put_state(&b, &L.now, 0);
        (void)write_record(PALA_RT_EVENT, ROLE_CONTROLLER, sizeof ROLE_CONTROLLER, L.out, b.n,
                           L.keep_bytes);
    }
    return PALA_OK;
}

static int say_software(void);

/* One record of the control program's, with room made for it if need be. */
static int store(int klass, uint16_t type, const uint8_t *body, size_t len)
{
    uint32_t unit, frame;
    int rc = PALA_OK, tries;

    if (!L.started)
        return PALA_E_ARG;
    if (L.stopped) {
        lose(klass);
        return PALA_E_SPACE;
    }
    if (L.unopened) {
        /* The power-up found no room and could erase nothing. There is
         * room now: its records come first. */
        uint8_t keep[BODY_MAX];

        L.quiet_move = 1;
        rc = move();
        L.quiet_move = 0;
        if (rc != PALA_OK) {
            lose(klass);
            return rc;
        }
        L.unopened = 0;
        memcpy(keep, body, len);
        rc = say_software();
        memcpy(L.pend, keep, len);
        body = L.pend;
        if (rc != PALA_OK) {
            lose(klass);
            return rc;
        }
    }
    unit = L.cfg->region[L.use].unit;
    frame = pala_flash_frame_size(unit, PALA_FIXED_HEADER_LEN + 4u +
                                            (uint32_t)sizeof ROLE_CONTROLLER + (uint32_t)len);
    if (klass == CLASS_NOTE) {
        uint32_t share = L.cfg->note_percent ? L.cfg->note_percent : 25u;

        if (L.note_bytes + frame > L.cfg->region[L.use].size / 100u * share) {
            lose(klass);
            return PALA_E_SPACE;
        }
    }
    for (tries = 0; tries < 2; tries++) {
        rc = say_lost();
        if (rc == PALA_OK)
            rc = write_record(type, ROLE_CONTROLLER, sizeof ROLE_CONTROLLER, body, len,
                              L.keep_bytes);
        if (rc != PALA_E_SPACE)
            break;
        rc = move();
        if (rc != PALA_OK)
            break;
    }
    if (rc != PALA_OK)
        lose(klass);
    else if (klass == CLASS_NOTE)
        L.note_bytes += frame;
    return rc;
}

/* ---- the calls ------------------------------------------------------------ */

static void put_state(bb *b, const sw_state *s, int prev)
{
    put_text(b, prev ? PALA_MCH_T_PREV_VERSION : PALA_MCH_T_VERSION, s->version, 64);
    if (s->have_image)
        put(b, prev ? PALA_MCH_T_PREV_IMAGE_DIGEST : PALA_MCH_T_IMAGE_DIGEST, s->image, 32);
    if (s->have_config)
        put(b, prev ? PALA_MCH_T_PREV_CONFIG_DIGEST : PALA_MCH_T_CONFIG_DIGEST, s->config, 32);
}

static int state_differs(const sw_state *a, const sw_state *b)
{
    return memcmp(a->version, b->version, sizeof a->version) != 0 || a->have_image != b->have_image ||
           a->have_config != b->have_config ||
           (a->have_image && memcmp(a->image, b->image, 32) != 0) ||
           (a->have_config && memcmp(a->config, b->config, 32) != 0);
}

int pala_log_start(const pala_log_config *cfg)
{
    pala_flash_info info[2];
    uint8_t boot_id[16];
    uint32_t unit, carry;
    int k, rc;

    if (!cfg || !cfg->erase || !cfg->now_ns || !cfg->boot_id || !cfg->software ||
        !cfg->software[0] || cfg->when_full > PALA_LOG_STOP || cfg->note_percent > 90 ||
        cfg->carry_percent > 50 || cfg->region[0].unit != cfg->region[1].unit)
        return PALA_E_ARG;
    memset(&L, 0, sizeof L);
    L.cfg = cfg;

    L.now.have = 1;
    if (cfg->version)
        memcpy(L.now.version, cfg->version, clip(cfg->version, 64));
    if (cfg->image_digest) {
        memcpy(L.now.image, cfg->image_digest, 32);
        L.now.have_image = 1;
    } else if (cfg->image && cfg->image_len) {
        pala_sha256_once(cfg->image, cfg->image_len, L.now.image);
        L.now.have_image = 1;
    }
    if (cfg->config && cfg->config_len) {
        pala_sha256_once(cfg->config, cfg->config_len, L.now.config);
        L.now.have_config = 1;
    }

    for (k = 0; k < 2; k++) {
        rc = pala_flash_probe(&L.work, &cfg->region[k], &info[k]);
        if (rc == PALA_OK && info[k].records == 0 &&
            ((!info[k].blank && !info[k].continuing) || !info[k].clean)) {
            /* never a log's, or an erase that did not finish */
            if (cfg->erase(cfg->ctx, k) != 0)
                return PALA_E_SINK;
            rc = pala_flash_probe(&L.work, &cfg->region[k], &info[k]);
        }
        if (rc != PALA_OK)
            return rc;
    }
    L.use = info[1].records && (!info[0].records || info[1].last_seq > info[0].last_seq);

    /* The size of what is kept free in a region for the move out of it. */
    unit = cfg->region[0].unit;
    carry = cfg->region[0].size / 100u * (cfg->carry_percent ? cfg->carry_percent : 25u);
    L.retired_frame = pala_flash_frame_size(unit, PALA_FIXED_HEADER_LEN + 4u +
                                                      (uint32_t)sizeof ROLE_NATIVE + 6u + 12u +
                                                      12u + 12u + 8u);
    /* A log that stops when it is full carries nothing over: what it
     * keeps free is the room for a receiver's confirmation, which is
     * what lets it go on. */
    L.keep_bytes = cfg->when_full == PALA_LOG_STOP
                       ? pala_flash_frame_size(unit, PALA_FIXED_HEADER_LEN + 4u +
                                                         (uint32_t)sizeof ROLE_CONTROLLER + 134u)
                       : carry + L.retired_frame;

    /* What the chain already says: the software last found, the last
     * confirmation of a receiver, how much was ever erased unconfirmed. */
    if (info[!L.use].records && (rc = read_region(!L.use, recover_one, NULL, NULL, NULL, 0)) != 0)
        return rc < 0 ? PALA_E_SINK : rc;
    if (info[L.use].records && (rc = read_region(L.use, recover_one, &L, NULL, NULL, 0)) != 0)
        return rc < 0 ? PALA_E_SINK : rc;
    L.region_first[0] = info[0].first_seq;
    L.region_first[1] = info[1].first_seq;

    cfg->boot_id(cfg->ctx, boot_id);
    if (!info[L.use].records)
        L.region_first[L.use] = 0;
    rc = pala_flash_open(&L.logs[L.use], &cfg->region[L.use], boot_id, PALA_TIER_A,
                         PALA_TIME_UNKNOWN, cfg->now_ns(cfg->ctx), 0);
    if (rc == PALA_E_SPACE && L.logs[L.use].full) {
        L.quiet_move = 1;
        rc = move();
        L.quiet_move = 0;
        if (rc == PALA_E_SPACE && L.stopped) {
            /* Full, and nothing may be erased: the log is there to be
             * exported and confirmed, and records nothing until then. */
            L.started = L.unopened = 1;
            lose(CLASS_OTHER);
            return PALA_OK;
        }
    } else if (rc == PALA_OK) {
        L.logs[L.use].keep = L.keep_bytes;
    }
    if (rc != PALA_OK)
        return rc;
    L.started = 1;
    rc = say_software();
    return rc == PALA_E_SPACE && L.stopped ? PALA_OK : rc;
}

/* What is installed, and that it is not what the last power-up found. */
static int say_software(void)
{
    const pala_log_config *cfg = L.cfg;
    int rc;
    bb b;

    begin(&b, PALA_MCH_SOFTWARE_STATE);
    put_text(&b, PALA_MCH_T_NAME, cfg->software, 64);
    put_state(&b, &L.now, 0);
    L.quiet_move = 1;
    rc = store(CLASS_OTHER, PALA_RT_EVENT, L.pend, b.n);
    L.quiet_move = 0;
    if (rc == PALA_OK && L.last.have && state_differs(&L.now, &L.last)) {
        begin(&b, PALA_MCH_SOFTWARE_CHANGED);
        put_text(&b, PALA_MCH_T_NAME, cfg->software, 64);
        put_state(&b, &L.now, 0);
        put_state(&b, &L.last, 1);
        rc = store(CLASS_OTHER, PALA_RT_EVENT, L.pend, b.n);
    }
    if (rc == PALA_OK)
        L.last = L.now;
    return rc;
}

static int with_fields(int klass, uint16_t type, unsigned kind, const char *name, int authorised,
                       const pala_field *fields, size_t n)
{
    size_t i;
    bb b;

    if (!name || !name[0] || (n && !fields))
        return PALA_E_ARG;
    begin(&b, (uint16_t)kind);
    put_text(&b, PALA_MCH_T_NAME, name, 64);
    if (authorised >= 0)
        put_u(&b, PALA_MCH_T_AUTHORISED, (uint64_t)authorised, 1);
    for (i = 0; i < n; i++)
        put_field(&b, &fields[i]);
    if (b.bad)
        return PALA_E_ARG; /* a name that is not one, or more than a body holds */
    return store(klass, type, L.pend, b.n);
}

int pala_log_decision(const char *function, const pala_field *fields, size_t n)
{
    return with_fields(CLASS_DECISION, PALA_RT_SAFETY, PALA_MCH_DECISION, function, -1, fields,
                       n);
}

int pala_log_note(const char *name, const pala_field *fields, size_t n)
{
    return with_fields(CLASS_NOTE, PALA_RT_EVENT, PALA_MCH_NOTE, name, -1, fields, n);
}

int pala_log_intervention(const char *channel, int authorised, const pala_field *fields, size_t n)
{
    if (authorised < 0 || authorised > 2)
        return PALA_E_ARG;
    return with_fields(CLASS_OTHER, PALA_RT_EVENT, PALA_MCH_INTERVENTION, channel, authorised,
                       fields, n);
}

int pala_log_config_changed(const char *item, const pala_field *from, const pala_field *to)
{
    pala_field both[2];

    if (!from || !to)
        return PALA_E_ARG;
    both[0] = *from;
    both[0].name = "from";
    both[1] = *to;
    both[1].name = "to";
    return with_fields(CLASS_OTHER, PALA_RT_EVENT, PALA_MCH_CONFIG_CHANGED, item, -1, both, 2);
}

int pala_log_config_replaced(const uint8_t *config, size_t len)
{
    sw_state was = L.now;
    int rc;
    bb b;

    if (!L.started || !config || !len)
        return PALA_E_ARG;
    pala_sha256_once(config, len, L.now.config);
    L.now.have_config = 1;
    begin(&b, PALA_MCH_CONFIG_CHANGED);
    put_text(&b, PALA_MCH_T_NAME, "configuration", 64);
    put(&b, PALA_MCH_T_CONFIG_DIGEST, L.now.config, 32);
    if (was.have_config)
        put(&b, PALA_MCH_T_PREV_CONFIG_DIGEST, was.config, 32);
    rc = store(CLASS_OTHER, PALA_RT_EVENT, L.pend, b.n);
    if (rc != PALA_OK)
        L.now = was;
    return rc;
}

/* ---- leaving the device ---------------------------------------------------- */

static int region_first(int which, uint64_t *first, uint64_t *count)
{
    pala_flash_info info;
    int rc = pala_flash_probe(&L.work, &L.cfg->region[which], &info);

    *first = info.first_seq;
    *count = rc == PALA_OK ? info.records : 0;
    return rc;
}

int pala_log_export(uint64_t from, pala_sink out, void *out_ctx)
{
    uint64_t first, count;
    int rc;

    if (!L.started || !out)
        return PALA_E_ARG;
    rc = region_first(!L.use, &first, &count);
    if (rc == PALA_OK && count && first + count > from)
        rc = read_region(!L.use, NULL, NULL, out, out_ctx, from) == 0 ? PALA_OK : PALA_E_SINK;
    if (rc != PALA_OK && rc != PALA_E_RULE)
        return rc; /* a region that is refused holds nothing to give */
    return read_region(L.use, NULL, NULL, out, out_ctx, from) == 0 ? PALA_OK : PALA_E_SINK;
}

typedef struct {
    uint64_t seq;
    uint8_t hash[32];
    uint8_t found;
} finding;

static int find_one(void *ctx, size_t hlen, uint32_t blen)
{
    finding *f = (finding *)ctx;

    (void)blen;
    if (rd(L.hdr + 12, 8) == f->seq) {
        pala_record_hash(L.hdr, hlen, f->hash);
        f->found = 1;
    }
    return 0;
}

int pala_log_ack(uint64_t upto, const uint8_t head[32], const char *receiver,
                 int64_t receiver_time_ns)
{
    finding f;
    int rc;
    bb b;

    if (!L.started || !head || !receiver || !receiver[0])
        return PALA_E_ARG;
    if (L.acked && upto < L.acked_upto)
        return PALA_E_RULE; /* a confirmation does not go back */
    memset(&f, 0, sizeof f);
    f.seq = upto;
    (void)read_region(!L.use, find_one, &f, NULL, NULL, 0);
    if (!f.found && read_region(L.use, find_one, &f, NULL, NULL, 0) != 0)
        return PALA_E_SINK;
    if (!f.found || memcmp(f.hash, head, 32) != 0)
        return PALA_E_RULE;
    begin(&b, PALA_MCH_EXPORT_ACK);
    put_u(&b, PALA_MCH_T_EXPORT_UPTO, upto, 8);
    put(&b, PALA_MCH_T_EXPORT_HEAD, head, 32);
    put_text(&b, PALA_MCH_T_RECEIVER, receiver, 64);
    put_u(&b, PALA_MCH_T_RECEIVER_TIME_NS, (uint64_t)receiver_time_ns, 8);
    L.acked = 1;
    L.acked_upto = upto;
    L.stopped = 0;
    /* The confirmation goes on the record where the log stands, in the
     * room kept for it, before anything is erased on the strength of
     * it. Only if there is no room at all is it written after. */
    rc = L.unopened ? PALA_E_SPACE
                    : write_record(PALA_RT_EVENT, ROLE_CONTROLLER, sizeof ROLE_CONTROLLER,
                                   L.pend, b.n, 0);
    if (rc == PALA_E_SPACE && !L.unopened) {
        L.logs[L.use].unreserved = 1;
        rc = write_record(PALA_RT_EVENT, ROLE_CONTROLLER, sizeof ROLE_CONTROLLER, L.pend, b.n,
                          0);
        L.logs[L.use].unreserved = 0;
    }
    if (rc == PALA_E_SPACE)
        rc = store(CLASS_OTHER, PALA_RT_EVENT, L.pend, b.n);
    return rc;
}

void pala_log_get_status(pala_log_status *out)
{
    memset(out, 0, sizeof *out);
    if (!L.started)
        return;
    out->next_seq = L.logs[L.use].writer.seq;
    {
        pala_flash_info oi;

        /* the other region, when it holds records, holds the older ones */
        out->first_seq = pala_flash_probe(&L.work, &L.cfg->region[!L.use], &oi) == PALA_OK &&
                                 oi.records
                             ? oi.first_seq
                             : L.region_first[L.use];
    }
    out->acked = L.acked;
    out->acked_upto = L.acked_upto;
    out->retired_total = L.retired_total;
    out->not_carried_total = L.not_carried_total;
    out->lost_notes = L.lost[CLASS_NOTE];
    out->lost_decisions = L.lost[CLASS_DECISION];
    out->lost_other = L.lost[CLASS_OTHER];
    out->stopped = L.stopped;
}
