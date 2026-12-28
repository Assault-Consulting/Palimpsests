---
title: Record first, act second, and what to do when the log cannot be written
slug: record-first-and-the-log-that-cannot-be-written
date: 2026-12-28
description: A log written before the action is stronger evidence than one written after. It also forces a decision most designs leave unmade: what the system does when the record cannot be written. Two answers, each with a run.
tags: audit-log, ai-agents, design
seo_title: Record before effect: when the log cannot be written
seo_description: Writing the record before the action forces one decision: what happens when the record cannot be written. Stop or carry on, each shown on a run.
page: /pala-1/
related: recording-agent-tool-calls, pala-1-three-design-principles, robot-audit-trail-ros2
---

Most software writes its log after the fact. The program does the thing, then writes a line saying it did. If it stops between the two, the thing happened and nothing says so.

For a program that only answers questions this rarely matters. For one that acts (sends a message, changes a file, calls a tool) the gap is the worst place to have one, because the record that is missing is the record of the last thing done before the failure.

The repair is old and simple: write the record first, act second. This note is about what follows from that order, because it forces a decision that most designs leave unmade.

## What the order buys

With the record first, a stop between the two steps leaves a record with no action behind it. That is an honest state: the log says an action was allowed, and nothing says it finished. With the record second, the same stop leaves an action with no record, and the log is silent about it.

The record written first is a record of what was allowed and about to happen. It is not a record that the thing worked. A request can leave the machine and the answer never come back. A log that turns that into "done" or "failed" has made something up. In the inference profile of PALA-1 this is written down as a rule: a tool result with the outcome `ok` means a result came back, not that the effect was confirmed.

## The decision the order forces

If the record must come first, then one day the record will not be writable: the disk is full, the storage is gone, the file cannot be opened. The action is waiting. There are two answers, and they are opposite.

- **Stop.** No record, no action. The log is complete by construction, and the system is only as available as its log.
- **Carry on.** The work continues, and the log says, as soon as it can write again, that records were lost and how many.

Neither is right everywhere. A program that sends messages on someone's behalf can wait. A machine in motion cannot be stopped by a full disk. What matters is that the choice is made on purpose, stated, and visible in the log afterwards.

## The first answer, on a run

Palimpsests Scriptor is a separate, pre-alpha project by the same author: a small kernel through which several programs (they can be language models) must pass every message, every change to shared data and every tool call. It takes the first answer. Its rule, in its own words: the record comes before the effect, and if the journal cannot be written, the kernel puts every actor in its safe state and stops serving.

Its smallest example has two actors. A planner sends a task to a worker; the worker reports back, then tries to send something the policy does not allow. The run, with the digests shortened here:

```
$ pscript pack run.toml -o run.json
$ pscript-run run.json
policy_loaded {"digest":"17bdd5bf…","run":1,"version":1}
actor_started {"actor":"planner", …}
actor_started {"actor":"worker", …}
message {"digest":"e7bf20bf…","from":"planner","rule":0,"schema":"task/1","to":"worker"}
delivered {"digest":"e7bf20bf…","from":"planner","to":"worker"}
message {"digest":"408112d0…","from":"worker","rule":1,"schema":"report/1","to":"planner"}
denied {"actor":"worker","reason":"no rule allows it","schema":"task/1","to":"planner","what":"message"}
actor_exit {"actor":"worker","reason":"closed: exit 0"}
delivered {"digest":"408112d0…","from":"worker","to":"planner"}
actor_exit {"actor":"planner","reason":"closed: exit 0"}
run_ended {"ended_with_it":[],"how":"done","run":1}
ended: every actor's process has ended; journal: 12 record(s), head 357df666a1c2d648
```

Two things in it are worth a second look. Each message has two records: `message` when the kernel allowed it, `delivered` when the receiver took it. And the refusal is on the record too. A log that holds only what was allowed cannot tell an action nobody asked for from one that was asked for and refused.

Now the same run with the journal on a file system too small to hold it:

```
$ pscript-run run.json
policy_loaded {"digest":"17bdd5bf…","run":1,"version":1}
actor_started {"actor":"planner", …}
actor_started {"actor":"worker", …}
what a record names could not be kept: …/journal.pala.bodies/e7bf20bf….json: No space left on device (os error 28)
the journal could not be written: …/journal.pala. The run is ended
ended: journal down; journal: 4 record(s), head 6356f82a54f1f2ab
$ echo $?
4
```

The planner's task was never sent. There is no `message` record and no delivery: the body the record would have named could not be kept, so the record was not written, so the effect did not happen. The run ended with its own exit code, and the four records that were written still form a sound chain.

## The second answer

Palimpsests itself takes the other answer, and says so in the format: the audit fails open and never blocks the work it records. The price is paid in the open. When records are dropped, a record of its own kind says which class of records, how many, and over what time, and that record is never dropped itself. A dropped record is survivable; a silently dropped one is a log that lies by omission.

The log for machines, a draft in release 0.17, states the same thing for a control program: the log never blocks the machine and never stops it. A full store either stops the *log* or gives up its oldest part, with a record of what was retired; in neither case does the machine wait.

So the two projects disagree, on purpose. A kernel that passes messages between programs can refuse to pass them. A serving layer in front of a model, or a log beside a motor controller, is not in a position to refuse.

## One format under both

The journal Scriptor wrote above is a PALA-1 chain. Its events follow a profile of its own, but the chain is the same one Palimpsests writes, so a program that shares no code with the kernel can check it. The released Palimpsests 0.17.0, in Python, reading the file the Rust kernel wrote, with the head from the run given as the anchor:

```
$ palimpsests pala verify journal.pala --anchor 357df666a1c2d6482758cadd4e0707700b57f926bfcbf15b4dddcafffa2d1c1b
consistency: 12 records, chain intact
anchor: 357df666… from manual
completeness: chain head matches the supplied anchor
witness: no WITNESS records — existence at a point in time is not attested
```

Three questions, three separate lines: is the chain whole, does it end where an outside note says it should, and is there anything outside the machine that says when. Here the third answer is no, and the report says so.

Both programs have the same author, so this is not an independent check of either. It shows something narrower: the record does not need the program that wrote it in order to be read.

## What this does not show

- The actors in the run are stand-ins, two short Python programs. Scriptor has been run with a language model that has no weights, not with a real one, and it is pre-alpha.
- Its journal and the file that keeps the journal's head are not signed and have no witness outside the machine. Someone who can write both can make them agree, and its own check says so on every run.
- A record written first says an action was allowed. Whether a service outside the machine did what it was asked is a question for that service's own records.
- Neither answer makes a system safe or lawful. Each is a statement of what the log will hold after a failure, which is what a person reading it later needs to know.

## Where to look

- [What a run of several models looks like, and the kernel's rules](https://github.com/andreysparish/Palimpsests-Scriptor)
- [The PALA-1 format](https://palimpsests.dev/pala-1/)
- [An audit trail for AI agents](https://palimpsests.dev/ai-agent-audit-trail/)
