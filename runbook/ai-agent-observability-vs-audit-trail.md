---
title: AI agent observability vs an audit trail: five questions to tell them apart
slug: ai-agent-observability-vs-audit-trail
group: check
order: 8
updated: 2026-12-04
description: Traces tell you why an agent was slow or wrong. An audit trail lets someone else check what it did. Five questions show which one you have, and what the other would add.
next: opentelemetry-genai-tool-calls, detect-log-tampering, how-to-log-what-an-ai-agent-did
seo_title: AI agent observability vs audit trail: five questions
seo_description: The difference between logging, observability and an audit trail for AI agents, as five questions you can ask of the system you already have.
---

Most teams that run AI agents already collect something: application logs, traces, a dashboard of calls and costs. That is observability. It answers your own questions: why was this slow, why did it fail, what did it cost.

An audit trail answers someone else's question: what did the agent do, and why should I believe your record of it? The two look alike, because both list tool calls. They are built for different readers, and one does not turn into the other by being kept longer.

Ask these five questions of what you have today.

## The five questions

### 1. If one old entry were changed tonight, would anyone find out?

In a database or a trace store, an administrator can edit or delete a row, and the rest of the data looks the same as before. That is fine for debugging. It is the first thing an outside reader will ask about.

**An audit trail:** every entry carries a fingerprint of the one before it, so a change shows from that point on. Try it on a copy of a Palimpsests log: change one byte, and

```text
consistency: BROKEN — body digest mismatch at seq [8]
```

### 2. Can a person outside your company check it without an account on your system?

If the only way to look at the record is your dashboard, the reader is trusting your dashboard.

**An audit trail:** a file, and a published description of its format, that someone can check with their own tools. No login, no key, no call to your servers.

### 3. Does checking it mean reading it?

Traces usually hold prompts, replies and tool arguments, because that is what you need to debug. For the same reason you cannot hand them to an outside party.

**An audit trail:** holds what happened and a fingerprint of the content, not the content. It can be checked in full by someone who is not allowed to read what the agent handled.

### 4. Does it say what it did not see?

Tracing samples. It drops data under load, and a span that never arrives leaves nothing behind. For performance work that is a fair trade.

**An audit trail:** has to state its own gaps. In a Palimpsests log, a stop that nobody closed and reports that were refused each leave a record, and the format has a record for entries dropped under load. A tool result whose success nobody observed is written as `unobserved`, not as `ok`.

### 5. Who decides when it is deleted?

Trace data lives for days or weeks and is removed by a setting. A record kept for a regulator or a customer has a period that someone can name, and when part of it is removed, the removal is itself on the record.

## Read your answers

- **Five times "no":** you have observability. It is the right tool for running the system, and it is not evidence.
- **Some "yes":** look at which. The first two are the ones an outside reader will not let go.
- You almost certainly want both, and they do not compete. They can be fed from the same place.

## Keep both from the same spans

If your agents already emit OpenTelemetry spans for tool calls, the same exporter can send them to a second address. Your trace store keeps getting them for debugging. Palimpsests reads the tool calls out of them and writes its own log: no prompts, and fingerprints in place of the arguments and results. The page on OpenTelemetry has the steps.

## What this page does not say

- **It does not say traces are worse.** A trace shows time, cost and the content of each step. An audit trail shows none of those, by design.
- **An audit trail is not a compliance product.** It is a record that other people can check. What your rules require of that record is yours to decide.
- **Palimpsests does not replace your tracing.** It does one job, the record. It has no dashboard, no cost view and no search over prompts.
- **A record built from spans is as complete as the spans.** If the tracing drops a span, the audit trail never sees that call.

## Last checked

- palimpsests 0.16.0 from PyPI, Linux, 4 December 2026. This page ran one thing: the one-byte change in question 1, on a copy of a server log. What it says about refused reports, unclosed stops and `unobserved` is shown with output on the checklist page, from the same day.

## Reference

- [What to log for an AI agent: a checklist](https://palimpsests.dev/runbook/what-to-log-for-ai-agents/)
- [Record tool calls from OpenTelemetry traces](https://palimpsests.dev/runbook/opentelemetry-genai-tool-calls/)
- [Verify without reading](https://palimpsests.dev/verify-without-reading/)
- [An audit trail for AI agents](https://palimpsests.dev/ai-agent-audit-trail/)
