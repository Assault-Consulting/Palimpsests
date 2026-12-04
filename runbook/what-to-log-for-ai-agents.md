---
title: What to log for an AI agent: a checklist you can run
slug: what-to-log-for-ai-agents
group: record
order: 7
updated: 2026-12-04
description: Nine things worth having on record about an AI agent, why each matters, and one command that shows whether your log holds it.
next: how-to-log-what-an-ai-agent-did, prove-what-an-ai-agent-did, rotate-a-hash-chained-log
seo_title: What to log for AI agents: a nine-point checklist
seo_description: What to log for an AI agent, and what to leave out: nine items, why each matters, and a command that shows whether your log has it.
---

When something goes wrong with an AI agent, the questions are always the same. What did it do? In what order? Did it work? Was anything missing from the record? This checklist is the list of things a log must hold to answer them.

Each item says why it matters and how it looks in a Palimpsests log. The examples come from one small log: an agent that read a file, sent an e-mail, failed to delete a file, was stopped in the middle of a command, and was started again.

## You need

- A log written by Palimpsests 0.16 or newer. The server keeps its own at `~/.config/palimpsests/serve.pala`.
- `jq`, to print one short line per record.

## See the whole log in one screen

```bash
palimpsests pala export ~/.config/palimpsests/serve.pala \
  | jq -r 'select(.summary|not) | [.seq, .type_name, (.kind_name // "-"), (.outcome_name // "-"), (.source_name // "-"), (.payload_digest.form // "-")] | @tsv'
```

```text
0    GENESIS -                 -           -                   -
1    EVENT   WRITER_OPEN       -           -                   -
2    BOOT    -                 -           -                   -
3    EVENT   TOOL_CALL         -           reported-by-client  keyed
4    EVENT   TOOL_RESULT       ok          reported-by-client  keyed
5    EVENT   TOOL_CALL         -           reported-by-client  keyed
6    EVENT   TOOL_RESULT       ok          reported-by-client  keyed
7    EVENT   TOOL_CALL         -           reported-by-client  keyed
8    EVENT   TOOL_RESULT       error       reported-by-client  keyed
9    EVENT   TOOL_CALL         -           reported-by-client  keyed
10   EVENT   REPORTS_REFUSED   -           -                   -
11   EVENT   TOOL_RESULT       cancelled   reported-by-client  none
12   EVENT   WRITER_CLOSE      -           -                   -
13   BOOT    -                 -           -                   -
14   EVENT   WRITER_OPEN       -           -                   -
15   EVENT   TOOL_CALL         -           reported-by-client  keyed
16   EVENT   TOOL_RESULT       unobserved  reported-by-client  keyed
17   EVENT   WRITER_CLOSE      -           -                   -
```

The columns are: number in the log, record type, what kind of event, how a tool ended, who reported it, and the form of the fingerprint. The command prints them separated by tabs; they are lined up here for reading.

## The checklist

### 1. Every tool call, before it runs

**Why:** a tool call is the agent acting on the world. If the call is written only after the tool returns, a crash in the middle leaves nothing.

**In the log:** a `TOOL_CALL` record. Lines 3, 5, 7, 9 and 15 above.

### 2. Every result, tied to its call

**Why:** "it called the tool" and "the tool came back" are two facts. You need both, and you need to know which result belongs to which call.

**In the log:** a `TOOL_RESULT` record that names its call by number and by fingerprint, so it cannot be moved to another call.

### 3. How it ended, including "we do not know"

**Why:** a log that writes `ok` when nobody checked is worse than no log.

**In the log:** `ok`, `error`, `timeout`, `cancelled`, or `unobserved`. Line 8 is a tool that failed. Line 16 is `unobserved`: the agent reported a result and did not say whether it succeeded, so the log does not say it either. `ok` means the tool returned. It does not mean the effect happened.

### 4. A call that never finished

**Why:** the action that was running when things stopped is usually the one you are looking for.

**In the log:** line 9 is a call. The server was stopped before any result came. On the way down it wrote line 11, `cancelled`, for that call. If the machine had lost power instead, line 9 would stand alone, and that would be true as well.

### 5. Who is speaking

**Why:** "the server saw the model ask for this tool" and "a client told the server it ran this tool" are different kinds of evidence.

**In the log:** `reported-by-client` or `parsed-from-wire` on every call and result.

### 6. Starts and stops

**Why:** a gap in time means something different if the writer was shut down properly than if it was killed.

**In the log:** `BOOT` at every start, `WRITER_OPEN` and `WRITER_CLOSE` around every run. A start with no close before it is a stop that nobody closed: a crash, a kill, a power cut. Above, both runs were closed.

### 7. Reports that were turned away

**Why:** if an agent tried to report and was refused, its actions are missing from the log, and the log should say so.

**In the log:** line 10, `REPORTS_REFUSED`. A request came with a wrong key. The verification report repeats it in words:

```text
reports_refused  at seq 10  1 report(s) to /v1/pala/events had not got in when this was written (0 refused with an empty credential, 1 with a wrong one, 0 read and rejected; 4 accepted): tool events a client tried to report may be missing from this chain
```

### 8. Time, and how far to trust it

**Why:** a clock can be wrong or set back. Order is what a log can prove; a time of day is a claim.

**In the log:** every record carries two clocks and a mark of how much the wall clock is trusted. The order of records is proved by the chain and does not depend on either.

### 9. What was deleted, and that it was

**Why:** logs are deleted for good reasons: a retention period ends, a person asks for erasure. A reader must be able to tell a declared deletion from a hole.

**In the log:** a record that says which part was removed and what came before it, or that a key was destroyed. See the two pages linked at the end.

## What not to log

- **The content.** Arguments, results, prompts and replies often hold personal data and secrets. A log that keeps them becomes a second copy you must protect, and a reason not to show the log to anyone. Palimpsests writes a fingerprint in their place.
- **A plain fingerprint of something guessable.** If the argument is an e-mail address, anyone who holds the log can try addresses until one matches. From version 0.16 the server writes keyed fingerprints, and the key stays with you. The last column above says `keyed`.
- **Success you did not see.** Write `unobserved`.

## What it does not tell you

- **This is a list of what is useful, not of what a law requires.** For the EU AI Act, the page on Article 12 sets these records beside the Act's text. This is not legal advice.
- **A log holds what was reported.** A tool that runs without a report is not in it, and nothing in the log can show that.
- **Three items are not in the example.** Records dropped under load, an incident flagged for a human, and a human's answer to it each have a record of their own in the format. None occurred in this small log, so none is shown.

## Last checked

- palimpsests 0.16.0 from PyPI, Linux, 4 December 2026: the log above was written by the server from reports sent with `curl`, across one restart. The listing and the report line are from that run.

## Reference

- [An audit trail for AI agents](https://palimpsests.dev/ai-agent-audit-trail/)
- [EU AI Act, Article 12: what the record supports](https://palimpsests.dev/eu-ai-act-article-12/)
- [Erase what a log can prove](https://palimpsests.dev/runbook/erase-data-from-an-ai-audit-log/)
- [The inference profile: every record kind](https://github.com/Assault-Consulting/Palimpsests/blob/v0.16.0/docs/specs/pala-1/profiles/inference.md)
