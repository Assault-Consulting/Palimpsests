---
title: How to make AI logs immutable, as far as that can be done
slug: make-ai-logs-immutable
group: check
order: 6
updated: 2026-12-04
description: No log on a machine you control is truly immutable or tamper-proof. Three layers get you close, and make sure that a change that does get through is seen.
next: detect-log-tampering, prove-a-log-is-append-only, rotate-a-hash-chained-log
seo_title: How to make AI logs immutable: three layers that hold
seo_description: Can AI agent logs be tampered with? Yes, by whoever owns the machine. Three layers make a log append-only and make any change show.
---

People ask for an immutable log, or a tamper-proof one. On a machine you control, there is no such thing. Whoever has full rights on the machine can change any file on it. What you can build is this: a log that is hard to change, and in which a change that happens anyway is seen by anyone who checks.

This page stacks three layers. The first stops ordinary changes. The second makes any change show. The third makes sure the proof does not live on the same machine as the log.

## You need

- A log written by Palimpsests. The server keeps its own at `~/.config/palimpsests/serve.pala`.
- Linux, and root, for layer 1. Layers 2 and 3 work everywhere.
- A second place that the person who runs this machine cannot write to: another machine, a ticket system, a mailbox.

## Steps

### 1. Let the system refuse everything but adding

Linux can mark a file so that data can be added at the end and nothing else: no change in the middle, no cut, no delete.

```bash
sudo chattr +a ~/.config/palimpsests/serve.pala
lsattr ~/.config/palimpsests/serve.pala
```

```text
-----a--------e------- /home/me/.config/palimpsests/serve.pala
```

Now try to break it. Changing a byte, deleting the file and emptying it all fail the same way:

```text
Operation not permitted
```

The server only ever adds to the end, so it keeps working. Started on a file marked this way, it wrote its records as usual:

```text
audit chain closed: 23 record(s), head a927fdabbf085e64a187ba5f45530b3dea29bf4dcf142db07f2bc19b9a60bce9
```

This layer stops mistakes, scripts and anyone without root. It does not stop root: `chattr -a` removes the mark. That is why there are two more layers.

### 2. Make any change show

Every record in the log carries a fingerprint of the record before it. Change one, and the fingerprints stop matching from there on.

```bash
palimpsests pala verify ~/.config/palimpsests/serve.pala
```

```text
consistency: 23 records, chain intact
completeness: NOT CHECKED — no --anchor supplied, so tail truncation or wholesale replacement would not have been detected
```

The first line says nothing inside was changed. The second line is honest about what this check cannot see: someone could cut records off the end, or write a whole new log from scratch, and a chain would still be a chain. Layer 3 closes that.

### 3. Keep the latest fingerprint somewhere else

When the server stops it prints the fingerprint of the last record, called the head. Send that one line to the second place: mail it, paste it into a ticket, copy it to another machine. Do it at every stop, or once a day.

Later, check the log against the line you saved:

```bash
palimpsests pala verify ~/.config/palimpsests/serve.pala --anchor-file head.txt
```

If the log was cut or replaced, this fails, even if the chain inside is perfect. The page on tampering shows both failures.

## What each layer stops

- **A mistake, a script, a user without root.** Layer 1 refuses the change. If it were not there, layers 2 and 3 would show it.
- **Root on this machine, changing a record inside the log.** Layer 1 does not stop root. Layer 2 shows the change.
- **Root on this machine, cutting the end off or writing a new log from scratch.** Layers 1 and 2 do not help. Layer 3 shows it, as long as root cannot reach the second place.

## What it does not do

- **It does not make the log immutable.** It makes a change either refused or visible. "Tamper-evident" is the accurate word, and the only promise a log on your own machine can keep.
- **It does not make the log true.** If the agent reported something wrong, the wrong thing is kept, unchanged.
- **A head stored next to the log protects nothing.** Whoever rewrites the log rewrites the file beside it.
- **Storage that cannot be overwritten helps, and does not replace the chain.** Write-once storage keeps the bytes. The chain is what lets someone else check them without trusting your storage.
- **The append-only mark has a cost.** After a crash, the server may need to remove a half-written record from the end of the file, and the mark forbids that: remove the mark, start the server, set the mark again. This page did not test that case, and did not test the mark together with log rotation.
- The mark is a Linux feature. macOS has a similar flag (`chflags uappnd`); Windows has no direct equal. Neither was tested here.

## Last checked

- palimpsests 0.16.0 from PyPI, Linux (ext4, as root), 4 December 2026: a server log marked with `chattr +a`. Overwriting a byte, deleting and emptying the file were each refused with "Operation not permitted". The server was then started on the marked file, took a report and closed the chain at 23 records, which verified. The outputs above are from that run.

## Reference

- [Check a log for tampering](https://palimpsests.dev/runbook/detect-log-tampering/)
- [What makes an audit log tamper-evident](https://palimpsests.dev/notes/what-makes-an-audit-log-tamper-evident/)
- [Protecting an audit log from being rewritten from scratch](https://palimpsests.dev/notes/protecting-an-audit-log-from-being-rewritten/)
