---
title: Prove what an AI agent did, one action at a time
slug: prove-what-an-ai-agent-did
group: check
order: 5
updated: 2026-12-04
description: Show another person that the agent called a tool with exactly these arguments, by handing over that one action and a key for it. Nothing else in the log is opened.
next: detect-log-tampering, audit-evidence-bundle, erase-data-from-an-ai-audit-log
seo_title: Prove what an AI agent did, one action at a time
seo_description: Prove what an AI agent did: hand over one tool call and a key for that record. The checker confirms it against the log, and sees nothing else.
---

The log does not hold what the agent sent to a tool. It holds a fingerprint of it. So the log alone cannot tell anyone what the arguments were. It can do something more useful: when you show the arguments, it can confirm that they are the ones the agent used, and no others.

This page proves one action to another person. You give them the arguments, and a key that opens that one record. They check it against their copy of the log. They learn nothing about any other record.

## You need

- A log written by the server of Palimpsests 0.16 or newer, and its key directory, `~/.config/palimpsests-keys`. Only the owner of the log has that directory.
- The arguments of the action you want to prove, as you kept them. The log does not have them.
- The other person needs a copy of the log and Palimpsests installed. They need no key directory and no account.

## Steps

### 1. Find the record

List the tool calls with their numbers:

```bash
palimpsests pala export ~/.config/palimpsests/serve.pala | grep '"kind_name":"TOOL_CALL"'
```

Say the action you want to prove is record 5: the agent sent an e-mail.

### 2. Put the arguments in a file

Write them as JSON, as the agent sent them. Spacing and the order of keys do not matter.

```bash
cat > arguments.json <<'JSON'
{"to": "anna.kovalenko@example.org", "subject": "Your invoice"}
JSON
```

### 3. Owner: print the key of that one record

```bash
palimpsests pala payload-key ~/.config/palimpsests/serve.pala --seq 5
```

It prints 64 characters. That is the key of record 5 and of nothing else. Hand over `arguments.json` and these 64 characters.

### 4. The other person: check

```bash
palimpsests pala payload-check serve.pala --seq 5 \
    --value arguments.json --record-key <the 64 characters>
```

```text
MATCH: the record at seq 5 commits to this value (keyed digest)
```

The command exits with 0. Record 5 was made from exactly these arguments.

### 5. Know what the other answers look like

Different arguments, same key:

```text
MISMATCH: the record at seq 5 does not commit to this value under this key
```

The same arguments and the same key, tried on record 15, where the agent sent the same e-mail again:

```text
MISMATCH: the record at seq 15 does not commit to this value under this key
```

That is the point of a key per record. The key you handed over opens record 5. It does not show that record 15 holds the same e-mail.

No key at all:

```text
UNDECIDED: this digest is keyed (key_id 4090903785) and no key was given; ask its owner for the record key
```

A record with no fingerprint, such as a call that was cancelled before any result:

```text
UNDECIDED: the record at seq 11 carries no payload digest
```

## Results as well as arguments

A result is proved the same way, with the number of the `TOOL_RESULT` record. If the tool returned plain text, put the exact text in a file and add `--raw`:

```bash
printf 'permission denied' > result.txt
palimpsests pala payload-check serve.pala --seq 8 --value result.txt --raw --record-key <key of record 8>
```

```text
MATCH: the record at seq 8 commits to this value (keyed digest)
```

## Exit codes

- `0` MATCH.
- `1` MISMATCH: the record was made from something else, or the key is not this record's.
- `3` UNDECIDED: no fingerprint on the record, no key, a key that was destroyed, or a key that is not 64 characters.

## What it does not tell you

- **It proves what was reported, not what happened.** A match says the agent reported these arguments for this call. Whether the tool then did what it was asked is another question.
- **You must have kept the arguments.** The log cannot give them back. If nobody kept them, nothing can be proved about them.
- **Check that the log itself is whole first.** A match against a log that someone rewrote means little. See the page on tampering.
- **A key you hand over stays handed over.** The other person can repeat the check for as long as they keep the key, even after you destroy your own keys.
- **Lose the key directory and you can prove nothing.** The log still verifies as a chain. Its fingerprints stop being checkable by anyone.
- **Results that are JSON objects, reported by your own code:** in 0.16.0 the server fingerprints such a result in a form this command does not reproduce, so the check answers MISMATCH for it. Arguments, and results that are text, are not affected.
- A log written before 0.16 holds plain fingerprints. For those, leave out `--record-key`: no key is needed, and anyone holding the log can test any guess.

## Last checked

- palimpsests 0.16.0 from PyPI, Linux, 4 December 2026: a log of 18 records written by the server across one restart. Every output on this page is from that run, with the checker pointed at an empty key directory so that it had only the record key.

## Reference

- [Check a log for tampering](https://palimpsests.dev/runbook/detect-log-tampering/)
- [Verify without reading](https://palimpsests.dev/verify-without-reading/)
- [Retention and erasure: what a fingerprint still tells](https://github.com/Assault-Consulting/Palimpsests/blob/v0.16.0/docs/RETENTION.md)
