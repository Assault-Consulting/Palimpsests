---
title: Erase what an AI log can prove, and leave the log whole
slug: erase-data-from-an-ai-audit-log
group: check
order: 7
updated: 2026-12-04
description: Destroy one key and the fingerprints in a log stop proving anything about what the tools were sent. The log still verifies, and it records that the key was destroyed.
next: rotate-a-hash-chained-log, prove-what-an-ai-agent-did, detect-log-tampering
seo_title: Erase data from an AI audit log without breaking it
seo_description: Delete what an AI audit log can prove about a person: destroy one key, the chain stays intact, and the log records that the key is gone.
---

A log that cannot be changed and a request to delete someone's data look like they cannot both be honoured. They can, because of what the log holds. It never held the data. It holds fingerprints of the data, made with a key. Destroy the key, and the fingerprints become numbers that match nothing. No record is touched, so the log still verifies.

This page destroys the key of a log and shows what every check answers afterwards.

## You need

- A log written by the server of Palimpsests 0.16 or newer. Older logs hold plain fingerprints, made with no key; this page does not apply to them.
- The key directory, `~/.config/palimpsests-keys`.
- The server stopped. It holds the log while it runs.

## Steps

### 1. Find the key the records were written under

```bash
palimpsests pala export ~/.config/palimpsests/serve.pala \
  | jq -c 'select(.payload_digest.key_id != null) | .payload_digest.key_id' | sort | uniq -c
```

```text
     10 4090903785
```

Ten records carry a fingerprint made under key `4090903785`. A log that was cut into parts has one key for each part.

### 2. Destroy the key

```bash
palimpsests pala payload-shred --key-id 4090903785 \
    --reason legal_erasure --detail "request E-17"
```

```text
destroyed: the key with key_id 4090903785; KEY_SHRED written to /home/me/.config/palimpsests/serve.pala
```

Two things happened, in this order. The key file was destroyed and checked to be gone. Then a `KEY_SHRED` record was added to the log, with the key's number, the reason and your note. The record states what was done, not what was planned.

`--reason` is `legal_erasure`, `retention_expiry`, `policy` or `unspecified`. `--detail` is a reference of yours, such as a ticket number. Do not put personal data in it: it stays in the log.

### 3. See what the checks answer now

The owner asks whether record 5 holds a known e-mail:

```bash
palimpsests pala payload-check ~/.config/palimpsests/serve.pala --seq 5 --value arguments.json
```

```text
UNDECIDED: the key with key_id 4090903785 was destroyed (KEY_SHRED at seq 25)
```

Nobody can answer that question any more, including you. The log itself is as sound as before:

```bash
palimpsests pala verify ~/.config/palimpsests/serve.pala
```

```text
consistency: 27 records, chain intact
```

Running the command a second time changes nothing:

```text
nothing to do: the key with key_id 4090903785 was destroyed before
```

## What is left in the log

- That a tool with a given name was called, when, in what order, and how it ended. Tool names are not erased. Do not put personal data in tool names.
- The fingerprints, which now prove nothing.
- The `KEY_SHRED` record: a statement by the writer that the key was destroyed.

## What it does not do

- **It destroys the copy of the key on this machine.** A backup of the key directory, a snapshot of the disk, a copy on another machine are yours to find and destroy. The record in the log says the key was destroyed here. It cannot show that no copy exists.
- **It erases by key, not by person.** One key covers every record in its part of the log. Destroying it ends the proof for all of them, not only for the person who asked. If you expect such requests, cut the log into smaller parts, so that each key covers less.
- **A record key that was handed over earlier still works.** If you once gave someone the key of one record so they could check it, they can still check that one record.
- **It cannot be undone.**
- **It does not delete what you kept elsewhere.** The arguments and results themselves were never in the log. If you stored them, delete them where you stored them.
- **Whether this satisfies a legal duty is for you and your lawyer.** This page shows what the tool does. It is not legal advice.
- The server writes the new records after this under a new key.

## Last checked

- palimpsests 0.16.0 from PyPI, Linux, 4 December 2026: a server log of 23 records with ten keyed fingerprints. The key was destroyed as on this page. The outputs are from that run. A record key printed before the destruction still gave MATCH for its record afterwards.

## Reference

- [Keep a log for six months without filling the disk](https://palimpsests.dev/runbook/rotate-a-hash-chained-log/)
- [Retention and erasure, in full](https://github.com/Assault-Consulting/Palimpsests/blob/v0.16.0/docs/RETENTION.md)
- [EU AI Act, Article 12](https://palimpsests.dev/eu-ai-act-article-12/)
