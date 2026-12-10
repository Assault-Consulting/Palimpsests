---
title: What an inspector can check in a robot's log without your keys
slug: what-an-inspector-can-verify
updated: 2026-12-10
description: You hand over one file. Some facts anyone can check from it alone, some need one number kept elsewhere, some need you to disclose a single record, and some no log can show. With the commands and their output.
eyebrow: Robots · checking a log
crumb: What an inspector can check
seo_title: What an inspector can verify without your keys
seo_description: Which facts about a robot's log anyone can check with no key and no access to its content, which need the owner, and which no log can show.
---

## One file changes hands

After an incident somebody outside your team wants to know what the machine did: a customer, an insurer, an authority. You give them the log, one file. You do not give them your keys, your software or access to the robot.

What they can establish falls into four groups. Everything shown here was run on a real log: ten records made by a ROS 2 node that had [its parameters recorded](https://palimpsests.dev/runbook/ros2-parameter-changes/). The inspector's side was run in an empty directory, with the file and nothing else.

## 1. From the file alone

```bash
pip install palimpsests
palimpsests pala verify robot.pala
```

```text
consistency: 10 records, chain intact
completeness: NOT CHECKED — no --anchor supplied, so tail truncation or wholesale replacement would not have been detected
witness: no WITNESS records — existence at a point in time is not attested
```

The first line is the one that needs nothing but the file: no record was changed, removed, inserted or moved. The other two lines say what was not checked, and why.

The inspector can also read every record's envelope (`palimpsests pala export robot.pala`):

- **The order and the count**: ten records, numbered without a gap.
- **What kind each is**: a power-up, a call, a result, the writer starting and stopping.
- **Names**: `/turtlesim/parameters`, `/turtlesim/parameter_event`. The name of an action or a node is not hidden.
- **How each call ended**, and which call a result belongs to.
- **Who says so**: each of these is marked `reported-by-client`.
- **When**: a counter that always runs and the date, with a field saying how far the clock can be believed.
- **The software that wrote the log**: `palimpsests 0.16.1; inference r10`.

What the inspector cannot read is what was asked or answered. Those are keyed fingerprints.

A change to the file shows. One bit flipped inside record 5:

```text
consistency: BROKEN — body digest mismatch at seq [5]
```

Records 5 and 6 taken out of the middle:

```text
consistency: BROKEN — chain breaks at seq [7]; sequence gaps at seq [7]
```

The format is published and frozen, and the check has been written independently from the specification alone, so the inspector does not have to use this program.

## 2. With one number kept somewhere else

The file alone cannot show that its end is missing. A log cut after record 6 is a shorter log that is whole:

```text
consistency: 7 records, chain intact
completeness: NOT CHECKED — no --anchor supplied, so tail truncation or wholesale replacement would not have been detected
```

What closes this is the fingerprint of the last record, kept where whoever holds the log cannot change it: sent to the customer each night, printed on a report, given to a witness. With it:

```bash
palimpsests pala verify robot.pala --anchor 75b8477df91b21a0ec9f2e32ec2cb91eef2bc0c0433e7e65e219b66e4c60feeb
```

```text
consistency: 10 records, chain intact
completeness: chain head matches the supplied anchor
```

and for the cut file:

```text
consistency: 7 records, chain intact
completeness: FAILED — the anchored head names no record in this chain — the log was replaced, rolled back, or truncated
```

The number can be handed over whenever a link exists. A machine with no network keeps writing and hands it over later; what was written before the hand-over is covered from then on.

## 3. With your help, one record at a time

The inspector asks what change was made at record 5. Guessing is not possible:

```text
$ palimpsests pala payload-check robot.pala --seq 5 --value 5.json
UNDECIDED: this digest is keyed (key_id 699688997) and no key was given; ask its owner for the record key
```

You print the key of that one record, and send it with the value:

```bash
palimpsests pala payload-key ~/.config/palimpsests/serve.pala --seq 5
```

The inspector checks:

```text
$ palimpsests pala payload-check robot.pala --seq 5 --value 5.json --record-key 6c6dadf5…
MATCH: the record at seq 5 commits to this value (keyed digest)
```

That key opens nothing else. Tried on record 7 with record 7's true value:

```text
MISMATCH: the record at seq 7 does not commit to this value under this key
```

So you decide, record by record, what is disclosed and to whom. The rest of the log stays checkable and unread. More on this: [prove what an AI agent did, one action at a time](https://palimpsests.dev/runbook/prove-what-an-ai-agent-did/).

## 4. What no log shows

- **That a report was true.** A result of `ok` is what the reporting code said. The log shows that it was said then, and not rewritten since.
- **What was never reported.** Code that reports nothing leaves no record.
- **Anything before recording began**, or while the recorder was not running.
- **Who was behind an action**, when the system that reports does not know. ROS 2, for one, does not say who changed a parameter.
- **That the machine was safe.** This is a record of what was asked and how it ended. It is not a safety function and not a finding of fault.

## What this means when you set it up

- **Names are readable.** Give actions and nodes names you are willing to show.
- **Hand the last fingerprint to someone else, regularly.** Without it, group 2 is closed to the inspector, and a cut log looks whole.
- **Keep what was reported if you may need to show it.** The log holds fingerprints. The value to check against one has to come from you.
- **Keep the keys apart from the log.** Whoever holds both can test any guess about any record.

## Read next

- [An audit trail for robots and autonomous machines](https://palimpsests.dev/robot-audit-trail/)
- [Verify without reading](https://palimpsests.dev/verify-without-reading/)
- [Check a log for tampering](https://palimpsests.dev/runbook/detect-log-tampering/)
- [PALA-1: the record format](https://palimpsests.dev/pala-1/)

## Questions

### Can an inspector check a robot's log without the owner's keys?

Yes, for whether the log is whole and in order: that needs only the file. Reading what was asked or answered needs the owner to disclose that record's key and value.

### Can the owner hide that records were deleted?

Not from the middle: a removed, changed or inserted record breaks the chain and the check says where. Cutting records off the end shows only if the fingerprint of the last record was given to someone else beforehand.

### What can someone read in the log without any key?

The order and number of records, their kinds, the names of actions and nodes, how each call ended, who reported it, and the times. Not the content of goals, parameters or results.

### Does disclosing one record expose the others?

No. Each record has its own key. The key of one record does not check any other.

### Does the inspector need Palimpsests to check the log?

No. The format is published and frozen, with test vectors, and a checker has been written from the specification alone.
