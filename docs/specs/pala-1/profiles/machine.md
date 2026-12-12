# PALA-1 machine profile

The third PALA-1 profile: record-body semantics for a machine's
controller keeping a log of its own software, its configuration, the
interventions it sees and the safety-related decisions it takes. This
document is a companion to the core specification (`../PALA-1.md`, §3.4)
and defines nothing about the envelope, the chain or verification: those
are the core's, and they hold here unchanged. A verifier needs nothing
from this document to answer the core's three questions.

| | |
|---|---|
| **Profile of** | PALA-1, version 1 |
| **Status** | **Draft r1** (2026-12-11). Not frozen. The numbers below are allocated and are what the reference code writes; until the profile is frozen a revision may still change them, and says so in §8 if it does. |
| **Emitted by** | `embedded/pala/log` (C, for a microcontroller) |
| **Read by** | `palimpsests machine report` (`palimpsests.audit.machine_report`) |
| **Licence** | CC0-1.0, like the core specification and its test vectors. |

**Why a profile of its own.** A chain follows exactly one profile (core
§3.4). The inference profile is metadata-only: none of its tags carries
content, and content a deployment logs anyway must be encrypted. A
machine's log is the opposite by purpose: the values a decision was
taken on are what an authority asks to see. The two disciplines cannot
hold in one profile.

**Open-content discipline.** Bodies under this profile are cleartext
(`key_id = 0`) unless a deployment encrypts them. Every value is
readable by whoever is given the chain. Therefore:

- a field MUST NOT carry personal data. An operator is a role or a
  pseudonymous identifier, never a name;
- what a manufacturer considers a trade secret is not put in a field.

The profile cannot enforce either rule; it states them.

---

## 1. `ORIGIN_ROLE` vocabulary

Open, as in the other profiles. Established names:

| Role | Component |
|---|---|
| `controller` | The machine's control program |
| `safety` | The safety path, where it is a separate component |
| `service` | A service or update tool acting on the machine |
| `native` | The storage layer writing its own records (§3) |

The reference code writes every record the control program asks for
under `controller`.

The core's `ORIGIN_CONFIG_DIGEST` MAY be carried on every record; §2.1
says how the same digest is recorded when it changes.

## 2. `EVENT` and `SAFETY` bodies

A body is a TLV sequence encoded as core §2.2, in this profile's own
namespace. Three tags and one kind have the numbers and meanings they
have in the inference profile, so that a storage layer and a reader
written for one serve the other:

| Type | Name | Value |
|---|---|---|
| 0x0001 | `EVT_KIND` | u16 — see the kind tables. MUST be present, first. |
| 0x0004 | `EVT_DETAIL` | UTF-8, ≤ 200 bytes — free text for a human reader |
| 0x0012–0x0015 | `SEG_*` | as inference profile §3.2 (kind 11) |

This profile's own tags start at 0x0100, and its own kinds at 200, so
that no number here has another meaning in another profile.

| Type | Name | Value |
|---|---|---|
| 0x0100 | `MCH_NAME` | UTF-8, ≤ 64 bytes — what the record is about: a software component, a configuration item, a channel, a function |
| 0x0101 | `MCH_VERSION` | UTF-8, ≤ 64 bytes — the version as the manufacturer writes it |
| 0x0102 | `MCH_IMAGE_DIGEST` | 32 bytes — SHA-256 of the installed image, taken by the device over the bytes it runs |
| 0x0103 | `MCH_CONFIG_DIGEST` | 32 bytes — SHA-256 of the configuration in force |
| 0x0104 | `MCH_PREV_VERSION` | as 0x0101, for the state before a change |
| 0x0105 | `MCH_PREV_IMAGE_DIGEST` | as 0x0102, before a change |
| 0x0106 | `MCH_PREV_CONFIG_DIGEST` | as 0x0103, before a change |
| 0x0107 | `MCH_AUTHORISED` | u8 — 0 no, 1 yes, 2 the device could not tell |
| 0x0108 | `MCH_FIELD` | one named value, §2.3. MAY repeat; order is kept. |
| 0x0110 | `MCH_EXPORT_UPTO` | u64 — `seq` of the last record the receiver confirmed |
| 0x0111 | `MCH_EXPORT_HEAD` | 32 bytes — `record_hash` of that record, as the receiver returned it |
| 0x0112 | `MCH_RECEIVER` | UTF-8, ≤ 64 bytes — who received, as the receiver names itself |
| 0x0113 | `MCH_RECEIVER_TIME_NS` | i64 — Unix time in nanoseconds, as the receiver stated it |
| 0x0118 | `MCH_RETIRED_FROM` | u64 — `seq` of the first record erased that no receiver had confirmed |
| 0x0119 | `MCH_RETIRED_TO` | u64 — `seq` of the last record erased |
| 0x011A | `MCH_RETIRED_TOTAL` | u64 — records this device has ever erased before a receiver confirmed them, this erasure included |
| 0x011B | `MCH_NOT_CARRIED_TOTAL` | u32 — records that were due to be carried over (§3.3) and were not, ever |
| 0x0120 | `MCH_ORIG_HEADER` | bytes — the complete header of a record, as it was written |
| 0x0121 | `MCH_ORIG_BODY` | bytes — the complete body of that record |

### 2.1 `EVENT` kinds

| `EVT_KIND` | Name | Body | Meaning |
|---|---|---|---|
| 11 | `SEGMENT_CONTINUATION` | inference profile §3.2 | The storage layer went on in another region or file. A continuation record MAY precede the `BOOT` of the power-up that opens the segment, when the segment before it had no room for that `BOOT`; `EVT_DETAIL` then says so. |
| 200 | `SOFTWARE_STATE` | `MCH_NAME`, `MCH_VERSION`, `MCH_IMAGE_DIGEST`, `MCH_CONFIG_DIGEST` (each optional but the name) | What is installed, as the device finds it. Written after every `BOOT`, before any record of kinds 201–203, 205 and 300 of that boot, and again as the first record of the control program in every segment, so that a segment read alone says what software wrote it. |
| 201 | `SOFTWARE_CHANGED` | the tags of 200, and `MCH_PREV_*` for what differs | The state found at this boot differs from the last `SOFTWARE_STATE` on the chain. Written by the device that notices, directly after its `SOFTWARE_STATE`. |
| 202 | `CONFIG_CHANGED` | `MCH_NAME`; `MCH_CONFIG_DIGEST` and `MCH_PREV_CONFIG_DIGEST`, or two `MCH_FIELD`s named `from` and `to` | A configuration item was changed while the machine ran. |
| 203 | `INTERVENTION` | `MCH_NAME` (the channel), `MCH_AUTHORISED`, any `MCH_FIELD`s | Someone or something acted on the machine's software or configuration through a channel the device can see: a service port, an update, a protection removed. |
| 204 | `EXPORT_ACK` | `MCH_EXPORT_UPTO`, `MCH_EXPORT_HEAD`, `MCH_RECEIVER`, `MCH_RECEIVER_TIME_NS` | A receiver confirmed having the chain up to a record. §4. |
| 205 | `NOTE` | `MCH_NAME`, any `MCH_FIELD`s | Anything else the control program wants on the record. Sheddable. |
| 206 | `RETIRED` | `MCH_RETIRED_FROM` and `MCH_RETIRED_TO` (both or neither), `MCH_RETIRED_TOTAL`, `MCH_NOT_CARRIED_TOTAL`, optionally `EVT_DETAIL` | Records no receiver had confirmed were erased to make room. §3.2 |
| 207 | `CARRIED` | `MCH_ORIG_HEADER`, `MCH_ORIG_BODY` | A copy of a record that was about to be erased. §3.3 |

### 2.2 `SAFETY` kinds

A `SAFETY` record is written by, or on behalf of, the safety path; the
log observes and decides nothing (core §3).

| `EVT_KIND` | Name | Body | Meaning |
|---|---|---|---|
| 300 | `DECISION` | `MCH_NAME` (the function), any `MCH_FIELD`s | A safety-related function took a decision: what it saw and what it decided. By convention one field is named `outcome`. |

### 2.3 `MCH_FIELD`

```
type: u8 | name_len: u8 | name: <name_len> bytes | value
```

`name` is 1 to 31 bytes of `a`–`z`, `0`–`9` and `_`, beginning with a
letter. A quantity carries its unit in its name: `distance_mm`,
`speed_mm_s`, `elapsed_ms`.

| `type` | Value |
|---|---|
| 1 | i64, little-endian |
| 2 | u64, little-endian |
| 3 | u8 — 0 false, 1 true |
| 4 | UTF-8 text, ≤ 120 bytes |
| 5 | bytes, ≤ 64 |

There is no floating-point type, for the reason the core gives against
JSON: two implementations must not disagree on a value. A fraction is
recorded in a smaller unit.

A reader shows fields in the order written. A name that repeats is
shown as often as it occurs. A reader that meets a `type` it does not
know shows the name and says the value is of an unknown type; it does
not fail.

## 3. What the storage layer writes

Records of kinds 11, 206 and 207, and `SHED` (core §3.3), are written by
the storage layer without the control program asking; those with a body
carry `ORIGIN_ROLE` `native`.

The log never blocks the machine and never stops it (core §3.3). What a
full store does to the *log* is a choice of the deployment between two
behaviours, both defined here. In neither does the machine wait.

### 3.1 Shedding

`SHED_CLASS` values under this profile:

| Value | Records lost |
|---|---|
| 1 | `NOTE` |
| 2 | `DECISION` |
| 3 | any other record of this profile |

- `NOTE` is the first to go. A storage layer MAY bound the share of a
  segment that notes fill; a note beyond it is refused to the caller.
- A `DECISION` that cannot be accepted is refused to the caller, which
  is told so.
- Every record refused or lost is counted, and a `SHED` record with the
  count is written before the next record that is not.

### 3.2 A full store: ring (the default)

The oldest segment makes room for new records, whether or not a receiver
has confirmed it (§4). Three rules keep that from being a way to lose
evidence quietly.

**It is recorded.** Before a segment holding records no receiver has
confirmed is erased, a `RETIRED` record is written in a segment that
stays: the range of `seq` erased that no receiver had confirmed, and the
running total of all such records on this device. Records of the
segment that a receiver had confirmed are in neither. The total only grows; a reader that has the last
`RETIRED` record of a device knows how many records it never gave to
anyone. A segment whose every record a receiver has confirmed is erased
without a `RETIRED` record: nothing was lost.

`RETIRED` without a range states the totals as they stand. It is written
when the segment that held the last statement of them is about to go, or,
with `EVT_DETAIL`, when a segment was erased that could not be read and
so could not be counted.

**Notes cannot crowd out the rest.** §3.1.

**What is rare and matters is carried over.** §3.3.

A storage layer with no room at all for the `RETIRED` record (every byte
kept for it was used up by writes that power losses cut short) erases
all the same and writes the record first thing in the segment it opens.
A power loss between the two leaves an erasure with no record; a reader
finds it by the count (§5, `erased_without_record`).

### 3.3 `CARRIED`

Before a segment is erased under §3.2, every record in it of kinds 201,
202 and 203, the last record of kind 204, and every record of kind 207
is copied into a segment that stays, as a `CARRIED` record holding the
original's header and body, byte for byte. A `CARRIED` record that is
itself carried over holds the original again, not the copy of it.

A record a receiver has confirmed is not carried: the receiver holds it.

What a reader can check on a copy, with nothing else: the header parses,
its `body_digest` is the SHA-256 of the body beside it, and so its
`record_hash` can be taken. If the reader also holds the original, or
any record whose `prev_hash` is that hash, the copy is tied to the chain
at that point. If it holds neither, the copy is a record whose content
is intact and whose place in the chain is stated, not shown.

The room a storage layer keeps for carried records is bounded. A record
that does not fit in it is not carried, and `MCH_NOT_CARRIED_TOTAL`
grows by one. A copy already carried is never given up for a newer
record: flooding a device with interventions cannot push an earlier one
out.

### 3.4 A full store: stop

Nothing is erased that a receiver has not confirmed. When the store is
full the device records nothing further, counts what it refuses, and
writes the `SHED` records once a receiver has confirmed enough for a
segment to be erased. The counts are kept in memory until then: a
device that loses power while stopped loses them, and the `SHED` record
it writes later states only what it refused since its last power-up.
A storage layer keeps room for one `EXPORT_ACK` so that a confirmation
can always be recorded. The machine goes on working throughout: whether
it should is a decision of its safety design, not of its log.

## 4. Leaving the device

A device keeps a record until a receiver has confirmed it.

1. The receiver asks for the records after a `seq`.
2. The device gives them.
3. The receiver checks the chain (core §7) and returns the
   `record_hash` of the last record it holds, its own name and its
   time.
4. The device compares that hash with its own for that `seq` and, if
   they agree, writes `EXPORT_ACK`, before it erases anything on the
   strength of the confirmation.
5. A segment whose every record is at or below the `MCH_EXPORT_UPTO` of
   an `EXPORT_ACK` on the chain is erased, when room is needed, without
   a `RETIRED` record.

How the two sides talk is not part of this profile. The reference code
has one way, lines of text over a serial port
(`embedded/pala/log/pala_link.h`, `palimpsests machine pull`), in which
the receiver asks again for the last record it holds and compares it
with its own before it keeps anything: a device that gives another
record for that `seq` is not the device the receiver's store came from.

A receiver that keeps every piece it was given and asks each time from
the record after the last one it holds ends with one chain from
`GENESIS`, checked by the core's rules alone. A piece that begins later
than `GENESIS` is checked from the `prev_hash` of its first record
(core §7), which a receiver holding the piece before it compares with
that piece's head.

`EXPORT_ACK` says a receiver *claimed* the records. It does not say the
receiver kept them, and the receiver's name and time are the receiver's
statements. A deployment that needs more than that uses the core's
`WITNESS`.

**Time.** A device with no clock records `time_trust` unknown, and its
records carry only the counter since boot. `MCH_RECEIVER_TIME_NS` then
bounds them: a record before an `EXPORT_ACK` was written no later than
the receiver's time in it, and a record after it no earlier than the
receiver's time in the one before, as far as the receiver's clock is
believed.

## 5. What a reader derives

- **The software history**: from the `SOFTWARE_STATE` records, which
  version and image ran over which range of `seq`.
- **`software_differs_without_record`**: a `SOFTWARE_STATE` differs
  from the one before it, no `INTERVENTION` and no `CONFIG_CHANGED`
  stands between the two, and the next record of the control program
  after it is not a `SOFTWARE_CHANGED`. Advisory. A reader compares only
  states with no record absent between them, and does not report a
  state that is the last record it holds.
- **`boot_without_software_state`**: a `BOOT` is followed by a record of
  kind 201–203, 205 or 300 before any `SOFTWARE_STATE`. Advisory.
- **`export_head_mismatch`**: the `MCH_EXPORT_HEAD` of an `EXPORT_ACK`
  is not the `record_hash` of the record at `MCH_EXPORT_UPTO`.
  Advisory.
- **What is missing, and whether the device said so**: the records
  absent from what the reader holds, against the `RETIRED` ranges and
  the last `MCH_RETIRED_TOTAL`.
- **`erased_without_record`**: more records are absent from what the
  reader holds than the last `MCH_RETIRED_TOTAL` it holds accounts for.
  Advisory. The `RETIRED` records of earlier erasures go with the
  segments that held them; the running total in the last one is what
  covers them.
- **`retired_total_went_back`**: a `MCH_RETIRED_TOTAL` is lower than an
  earlier one. Advisory.
- **`carried_copy_differs`**: the header in a `CARRIED` record is not
  the header the reader holds for that `seq`, or its `body_digest` is
  not the digest of the body beside it. Advisory.
- **Records not carried**: the last `MCH_NOT_CARRIED_TOTAL`, shown as a
  number.

## 6. What this profile does not show

- That a `DECISION` was right, or that the values in its fields were
  what the sensors gave. It is what the program said it saw.
- An intervention the device did not notice. What it can show is its
  effect: a `SOFTWARE_STATE` that differs with nothing recorded between.
- That an image digest was taken honestly by software that has itself
  been replaced. That needs a root of trust below the program, which is
  the core's tier B and outside this profile.
- That a receiver kept what it confirmed.
- What an erased record said, unless it was carried over. `RETIRED`
  shows that records are gone and how many, never what was in them.
- Anything against whoever can rewrite the whole store and holds no
  key the reader trusts. A chain with no anchor outside the device
  shows consistency, not origin; the core's anchors and tier B are what
  show more.

## Annex A (informative). Regulation (EU) 2023/1230, Annex III

A reading aid, not a statement of conformity. The harmonised standards
were not consulted.

| Text | Record |
|---|---|
| 1.1.9 — identify the software installed | `SOFTWARE_STATE` |
| 1.1.9 — evidence of a legitimate or illegitimate intervention in the software, or of a modification of the software or its configuration | `INTERVENTION`, `SOFTWARE_CHANGED`, `CONFIG_CHANGED`; reader advisory `software_differs_without_record` |
| 1.2.1 (f) — tracing log of data generated in relation to an intervention and of versions of safety software uploaded, five years | the same records; §3.3 and §4 for how they outlive the device's store. Five years is kept by a receiver, or by a store sized for it: a ring on a small device does not keep it by itself |
| 1.2.1, second paragraph, (b) — recording of data on the safety-related decision-making process, one year | `DECISION` |
| 1.1.9 — protection against accidental or intentional corruption | the core's chain; a storage layer that programs each unit once |

## 7. Open before the freeze

1. Whether `EXPORT_ACK` should also carry the receiver's signature, and
   under what scheme. Without one, a confirmation is as good as the
   channel it came through.
2. Whether `MCH_FIELD` needs a type for a signed fixed-point number with
   a stated scale, or the unit-in-name rule is enough.
3. Test vectors, and a reading by an implementation written from this
   text alone.
4. Encrypted bodies as an option of the reference code.

## 8. Revision history

- **r1** (2026-12-11) — first draft.
