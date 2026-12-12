/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0
 *
 * A machine's log, for the one who writes the control program.
 *
 * Start it once with what the device is and where the log lives, then
 * say what happened in one call each. Chains, frames, regions and the
 * profile's numbers stay below this header.
 *
 *     static const pala_log_config cfg = { ... };
 *     pala_log_start(&cfg);
 *
 *     PALA_DECISION("protective_stop",
 *         PALA_I("distance_mm", distance),
 *         PALA_I("limit_mm", limit),
 *         PALA_S("outcome", "stop"));
 *
 * The log is open: whoever is given it reads every value. Put no
 * personal data in a field; an operator is a role, not a name.
 *
 * Not for an interrupt handler or a control loop yet: a call writes to
 * flash and returns when the record is there.
 *
 * One log per program. No heap. Records follow the machine profile,
 * docs/specs/pala-1/profiles/machine.md.
 */
#ifndef PALA_LOG_H
#define PALA_LOG_H

#include "pala_flash.h"
#include "pala_machine.h"

#ifdef __cplusplus
extern "C" {
#endif

/* What to do when both regions are full of records no receiver has
 * confirmed. Either way the machine is never held up by its log. */
#define PALA_LOG_RING 0 /* the oldest region makes room; that it did is on the record */
#define PALA_LOG_STOP 1 /* nothing is erased; new records are counted as lost */

typedef struct {
    /* ---- where the log lives ---- */
    pala_flash_dev region[2];
    int (*erase)(void *ctx, int which);        /* region 0 or 1, whole; 0 on success */
    uint64_t (*now_ns)(void *ctx);             /* since power-up, never going back */
    void (*boot_id)(void *ctx, uint8_t out[16]); /* never the same twice on a device */
    void *ctx;

    /* ---- what the device is ---- */
    const char *software;     /* a name, e.g. "arm-controller" */
    const char *version;      /* as you write it, e.g. "2.4.1" */
    const uint8_t *image;     /* the program as it lies in memory, or NULL */
    size_t image_len;
    const uint8_t *image_digest; /* or its SHA-256, 32 bytes, where the platform has it */
    const uint8_t *config;    /* the settings in force, or NULL */
    size_t config_len;

    /* ---- policy; 0 gives the default ---- */
    uint8_t when_full;        /* PALA_LOG_RING (default) or PALA_LOG_STOP */
    uint8_t note_percent;     /* of a region, that notes may fill; default 25 */
    uint8_t carry_percent;    /* of a region, kept for records carried over; default 25 */
    uint64_t retention_s;     /* declared in the chain; not enforced by the device */
} pala_log_config;

/* Find the log or begin one, record the power-up and what is installed.
 * If the version, the image or the settings differ from what the last
 * power-up recorded, that is recorded too. `cfg` must outlive the log. */
int pala_log_start(const pala_log_config *cfg);

/* A safety-related function decided something: what it saw and what it
 * decided. By convention one field is named "outcome". If the record
 * cannot be taken the call says so, and the loss is put on the record
 * when there is room again. */
int pala_log_decision(const char *function, const pala_field *fields, size_t n);

/* One setting changed while the machine ran. */
int pala_log_config_changed(const char *item, const pala_field *from, const pala_field *to);

/* The settings as a whole changed: their new bytes are digested and the
 * old and the new digest recorded. */
int pala_log_config_replaced(const uint8_t *config, size_t len);

/* Something acted on the software or the settings through a channel the
 * device can see. authorised: 0 no, 1 yes, 2 the device cannot tell. */
int pala_log_intervention(const char *channel, int authorised, const pala_field *fields,
                          size_t n);

/* Anything else. Notes are the first to go when room is short, and how
 * many went is recorded. */
int pala_log_note(const char *name, const pala_field *fields, size_t n);

/* ---- leaving the device ------------------------------------------------ */

/* Every record with seq >= from, oldest first, as a PALA-1 container. */
int pala_log_export(uint64_t from, pala_sink out, void *out_ctx);

/* A receiver says it holds the chain up to `upto`, and names the hash of
 * that record. If the hash is the device's own for that record, the
 * confirmation is recorded and what it covers may make room later
 * without a gap. PALA_E_RULE: the hash is not ours, or the record is no
 * longer here. */
int pala_log_ack(uint64_t upto, const uint8_t head[32], const char *receiver,
                 int64_t receiver_time_ns);

/* ---- what the log can tell about itself ------------------------------- */

typedef struct {
    uint64_t next_seq;          /* the seq the next record will get */
    uint64_t first_seq;         /* the oldest record still on the device */
    uint64_t acked_upto;        /* meaningful when acked is 1 */
    uint64_t retired_total;     /* records ever erased before a receiver had them */
    uint32_t not_carried_total; /* records due to be carried over that did not fit */
    uint32_t lost_notes;        /* since the last record of the loss */
    uint32_t lost_decisions;
    uint32_t lost_other;
    uint8_t acked;
    uint8_t stopped;            /* PALA_LOG_STOP and no room: nothing is being recorded */
} pala_log_status;

void pala_log_get_status(pala_log_status *out);

/* ---- the calls, written the short way ---------------------------------- */

#define PALA_FIELDS_(...) (const pala_field[]){__VA_ARGS__}, \
    sizeof((const pala_field[]){__VA_ARGS__}) / sizeof(pala_field)

#define PALA_DECISION(function, ...) pala_log_decision((function), PALA_FIELDS_(__VA_ARGS__))
#define PALA_NOTE(name, ...) pala_log_note((name), PALA_FIELDS_(__VA_ARGS__))
#define PALA_INTERVENTION(channel, authorised, ...) \
    pala_log_intervention((channel), (authorised), PALA_FIELDS_(__VA_ARGS__))
#define PALA_CONFIG_CHANGED(item, from, to) \
    pala_log_config_changed((item), &(const pala_field)PALA_I("from", (from)), \
                            &(const pala_field)PALA_I("to", (to)))

#ifdef __cplusplus
}
#endif

#endif
