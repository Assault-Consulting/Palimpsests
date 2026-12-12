/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0
 *
 * libFuzzer harness for the machine's log in embedded/pala/log.
 *
 * The input is a life of a device: power-ups, records of every kind,
 * a receiver's confirmations, the power going during a program
 * operation or half way through an erase. The flash is two simulated
 * regions that hold the code to the rules of flash. After every
 * power-up that still has power, this is held:
 *
 *   - the log opened. There is no state of the two regions, reached by
 *     the log's own writes and any losses of power, from which it does
 *     not go on;
 *   - what it gives out is one chain the verifier accepts, with no seq
 *     missing, beginning at the seq the log says is its first;
 *   - the count of records erased unconfirmed never goes back and never
 *     exceeds the number of records that are gone;
 *   - told to stop when full, it has erased nothing a receiver did not
 *     confirm;
 *   - a confirmation naming the device's own hash is taken, and one
 *     naming another is refused;
 *   - whatever arrives on the line a receiver talks on (pala_link), the
 *     device answers or passes over, and its log stays one chain.
 *
 *   clang -g -O1 -fsanitize=fuzzer,address,undefined -Iembedded/pala/include \
 *       -Iembedded/pala/ports -Iembedded/pala/log fuzz/fuzz_pala_log.c \
 *       embedded/pala/src/pala_core.c embedded/pala/ports/pala_flash.c \
 *       embedded/pala/log/pala_log.c embedded/pala/log/pala_link.c -o fuzz_pala_log
 *
 * With -DPALA_FUZZ_STANDALONE it builds without libFuzzer and runs a
 * fixed number of generated inputs.
 */
#include "pala_link.h"
#include "pala_log.h"

#include <stdlib.h>
#include <string.h>

#define FZ_REGION 8192u

typedef struct {
    uint8_t data[FZ_REGION];
    uint8_t programmed[FZ_REGION];
    uint8_t unreadable[FZ_REGION];
} fz_region;

static struct {
    fz_region r[2];
    uint32_t unit;
    long cut_in;    /* program units until the power goes; 0: it stays */
    int cut_mode;
    int erase_cut;  /* the next erase stops half way and the power goes */
    int power;
    uint64_t now;
    uint8_t boots;
} fz;

static int fz_read(void *ctx, uint32_t addr, uint8_t *buf, size_t n)
{
    fz_region *r = (fz_region *)ctx;
    size_t i;

    if (addr > FZ_REGION || n > FZ_REGION - addr)
        abort(); /* a read outside the region */
    for (i = 0; i < n; i++)
        if (r->unreadable[addr + i])
            return -1;
    memcpy(buf, r->data + addr, n);
    return 0;
}

static int fz_program(void *ctx, uint32_t addr, const uint8_t *buf, size_t n)
{
    fz_region *r = (fz_region *)ctx;
    size_t i;

    if (addr % fz.unit || n % fz.unit || n == 0 || addr > FZ_REGION || n > FZ_REGION - addr)
        abort(); /* not whole units, or outside the region */
    if (!fz.power)
        return -1;
    for (i = 0; i < n; i += fz.unit) {
        size_t b;

        if (r->programmed[addr + i])
            abort(); /* a unit programmed a second time: it was not erased */
        r->programmed[addr + i] = 1;
        if (fz.cut_in && --fz.cut_in == 0) {
            fz.power = 0;
            for (b = 0; b < fz.unit; b++) {
                if (fz.cut_mode)
                    r->unreadable[addr + i + b] = 1;
                else
                    r->data[addr + i + b] &= (uint8_t)(buf[i + b] | (0x5Au + 29u * b));
            }
            return -1;
        }
        for (b = 0; b < fz.unit; b++)
            r->data[addr + i + b] &= buf[i + b];
    }
    return 0;
}

static int fz_erase(void *ctx, int which)
{
    size_t n = FZ_REGION;

    (void)ctx;
    if (!fz.power)
        return -1;
    if (fz.erase_cut) {
        fz.erase_cut = 0;
        fz.power = 0;
        n = FZ_REGION / 2;
    }
    memset(fz.r[which].data, 0xFF, n);
    memset(fz.r[which].programmed, 0, n);
    memset(fz.r[which].unreadable, 0, n);
    return fz.power ? 0 : -1;
}

static uint64_t fz_now(void *ctx)
{
    (void)ctx;
    return fz.now += 1000;
}

static void fz_boot_id(void *ctx, uint8_t out[16])
{
    (void)ctx;
    memset(out, fz.boots, 16);
}

static struct {
    uint8_t bytes[2 * FZ_REGION];
    size_t len;
} fz_out;

static int fz_sink(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    if (n > sizeof fz_out.bytes - fz_out.len)
        abort(); /* more records than the regions can hold */
    memcpy(fz_out.bytes + fz_out.len, p, n);
    fz_out.len += n;
    return 0;
}

static uint64_t seq_of(const uint8_t *header)
{
    uint64_t v = 0;
    int i;

    for (i = 7; i >= 0; i--)
        v = v << 8 | header[12 + i];
    return v;
}

/* What the device gives out is one chain. Leaves the seq and the hash
 * of its last record for a receiver to confirm. */
static int fz_check(uint64_t *last, uint8_t hash[32])
{
    pala_log_status st;
    pala_verifier v;
    size_t at = 0;
    uint64_t expect = 0;
    int started = 0;

    fz_out.len = 0;
    if (pala_log_export(0, fz_sink, NULL) != PALA_OK)
        abort();
    pala_log_get_status(&st);
    while (at < fz_out.len) {
        size_t hlen = 0;
        uint32_t blen = 0;

        if (fz_out.len - at < PALA_FIXED_HEADER_LEN ||
            pala_record_extent(fz_out.bytes + at, &hlen, &blen) != PALA_OK ||
            hlen + blen > fz_out.len - at)
            abort(); /* something that is not a record */
        if (!started) {
            if (seq_of(fz_out.bytes + at) != st.first_seq)
                abort(); /* the log is wrong about its own first record */
            expect = st.first_seq;
            pala_verifier_init(&v, expect ? fz_out.bytes + at + 36 : NULL, NULL, NULL, NULL);
            started = 1;
        }
        if (seq_of(fz_out.bytes + at) != expect++)
            abort(); /* a record is missing in what the device holds */
        pala_verifier_step(&v, fz_out.bytes + at, hlen);
        *last = seq_of(fz_out.bytes + at);
        pala_record_hash(fz_out.bytes + at, hlen, hash);
        at += hlen + blen;
    }
    if (started && !pala_verifier_chain_ok(&v))
        abort(); /* a chain the verifier refuses */
    if (started && expect != st.next_seq)
        abort();
    return started;
}

static int fz_line_out(void *ctx, const uint8_t *bytes, size_t n)
{
    (void)ctx;
    (void)bytes;
    (void)n;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const uint8_t units[6] = {1, 2, 4, 8, 16, 32};
    static pala_log_config cfg;
    static const uint8_t image[] = "the image";
    uint8_t settings[8];
    uint64_t retired = 0, last = 0, confirmed = 0;
    int any_confirmed = 0;
    uint8_t hash[32];
    int up = 0, power_ups = 0, stop;
    size_t i;

    if (size < 2)
        return 0;
    memset(&fz, 0, sizeof fz);
    memset(fz.r[0].data, 0xFF, FZ_REGION);
    memset(fz.r[1].data, 0xFF, FZ_REGION);
    fz.unit = units[data[0] % 6];
    fz.cut_mode = data[0] >> 7;
    stop = (data[0] >> 6) & 1;
    memset(&cfg, 0, sizeof cfg);
    cfg.region[0].read = cfg.region[1].read = fz_read;
    cfg.region[0].program = cfg.region[1].program = fz_program;
    cfg.region[0].size = cfg.region[1].size = FZ_REGION;
    cfg.region[0].unit = cfg.region[1].unit = fz.unit;
    cfg.region[0].ctx = &fz.r[0];
    cfg.region[1].ctx = &fz.r[1];
    cfg.erase = fz_erase;
    cfg.now_ns = fz_now;
    cfg.boot_id = fz_boot_id;
    cfg.software = "fuzzed";
    cfg.image = image;
    cfg.image_len = sizeof image - 1;
    cfg.config = settings;
    cfg.config_len = sizeof settings;
    cfg.when_full = stop ? PALA_LOG_STOP : PALA_LOG_RING;
    memset(settings, 0, sizeof settings);

    for (i = 1; i < size && i < 40 && power_ups < 5; i++) {
        uint8_t op = data[i] & 7, arg = data[i] >> 3;
        pala_log_status st;
        int k, rc;

        if (i == 1 || op >= 4) {
            /* a power-up: clean, cut during a program unit, or with the
             * next erase cut short; sometimes with other software */
            power_ups++;
            fz.power = 1;
            fz.cut_in = op == 4 ? 1 + arg * 9 : 0;
            fz.erase_cut = op == 6;
            fz.boots++;
            cfg.version = arg & 1 ? "1.1" : "1.0";
            if (op == 7)
                settings[0] = arg;
            rc = pala_log_start(&cfg);
            up = rc == PALA_OK;
            if (!up && fz.power)
                abort(); /* with power, the log always opens */
            if (up && fz.power) {
                (void)fz_check(&last, hash);
                pala_log_get_status(&st);
                if (st.retired_total < retired || st.retired_total > st.first_seq)
                    abort(); /* the count went back, or counts what is still here */
                if (stop && st.first_seq && !(any_confirmed && st.first_seq <= confirmed + 1))
                    abort(); /* told to stop, it erased what no one confirmed */
                retired = st.retired_total;
            }
            continue;
        }
        if (!up || !fz.power)
            continue;
        if (op == 0) {
            for (k = 0; k <= arg && fz.power; k++)
                (void)PALA_DECISION("stop", PALA_I("distance_mm", k), PALA_S("outcome", "stop"));
        } else if (op == 1) {
            for (k = 0; k <= arg && fz.power; k++)
                (void)PALA_NOTE("battery", PALA_U("millivolts", k), PALA_B("charging", k & 1));
        } else if (op == 2) {
            (void)PALA_INTERVENTION("service_port", arg % 3, PALA_X("token", settings, arg % 9));
            (void)PALA_CONFIG_CHANGED("limit_mm", arg, arg + 1);
            if (arg & 16) {
                settings[1]++;
                (void)pala_log_config_replaced(settings, sizeof settings);
            }
        } else if (fz_check(&last, hash)) {
            /* a receiver took everything and confirms it; now and then
             * with a hash that is not the device's */
            hash[0] ^= (uint8_t)(arg == 31);
            if (arg != 31) {
                any_confirmed = 1;
                confirmed = last;
            }
            rc = pala_log_ack(last, hash, "receiver", 1);
            if (fz.power && ((arg == 31) != (rc == PALA_E_RULE)))
                abort(); /* a right hash refused, or a wrong one taken */
        }
    }
    if (up && fz.power) {
        /* The line: the input as it is, then requests cut out of it. */
        static const char *const asks[] = {"PALA STATUS\n", "PALA EXPORT ", "PALA ACK ",
                                           "PALA ACK 0 ", "\n"};
        pala_link link;

        fz.cut_in = 0;
        pala_link_init(&link, fz_line_out, NULL);
        pala_link_feed(&link, data, size);
        for (i = 0; i < size && i < 6; i++) { /* an export reads both regions: a few */
            const char *ask = asks[data[i] % 5];

            pala_link_feed(&link, (const uint8_t *)ask, strlen(ask));
            pala_link_feed(&link, data + i, size - i > 70 ? 70 : size - i);
            pala_link_feed(&link, (const uint8_t *)"\n", 1);
        }
        if (fz.power)
            (void)fz_check(&last, hash);
    }
    return 0;
}

#ifdef PALA_FUZZ_STANDALONE
#include <stdio.h>

static uint64_t rng_state = 0x9E3779B97F4A7C15ull;

static uint32_t rnd(void)
{
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return (uint32_t)(rng_state >> 16);
}

int main(int argc, char **argv)
{
    long runs = argc > 1 ? strtol(argv[1], NULL, 0) : 20000, n;

    if (argc > 2)
        rng_state ^= strtoull(argv[2], NULL, 0);
    for (n = 0; n < runs; n++) {
        uint8_t buf[40];
        size_t len = 2 + rnd() % 38, i;

        for (i = 0; i < len; i++) {
            uint32_t r = rnd();
            /* mostly records, in long runs: a region has to fill */
            buf[i] = (uint8_t)(i && r % 10 < 7 ? (r >> 8 & 0xF8) | (r >> 4) % 3 : r >> 8);
        }
        LLVMFuzzerTestOneInput(buf, len);
    }
    printf("%ld inputs, no finding\n", runs);
    return 0;
}
#endif
