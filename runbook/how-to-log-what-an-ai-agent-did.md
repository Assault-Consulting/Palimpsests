---
title: How to log what an AI agent did, from your own code
slug: how-to-log-what-an-ai-agent-did
group: record
order: 0
updated: 2026-12-04
description: Two HTTP calls from the place where your agent runs a tool, and every action lands in a log that cannot be changed without the change showing. No SDK, any language.
next: what-to-log-for-ai-agents, log-claude-code-tool-calls, detect-log-tampering
seo_title: How to log what an AI agent did: two HTTP calls
seo_description: Log AI agent actions from your own code with two HTTP calls. Each tool call and result lands in a tamper-evident activity log on your machine.
---

An AI agent acts by calling tools: it reads a file, sends a message, runs a command. Logging what the agent did means writing down each of those calls and what came back, in a place the agent cannot edit afterwards.

This page does it for an agent you wrote yourself, in any language. You add two HTTP calls where your code runs a tool. If your agent is Claude Code, OpenCode, LiteLLM or an MCP client, use the page for that client instead; they are linked at the end.

## You need

- Python 3.11 or newer on the machine that will keep the log.
- An agent whose code you can change, at the place where it runs a tool.
- `curl`, to try it before you touch the agent.

## Steps

### 1. Start the server that keeps the log

```bash
pip install 'palimpsests[serve]'
export PALIMPSESTS_ALLOW_UNENCRYPTED_AUDIT=1
export PALIMPSESTS_SERVE_API_KEY=choose-a-long-random-string
palimpsests serve
```

```text
serving OpenAI-compatible endpoint on http://127.0.0.1:11435  (structured tool loops recorded to serve.pala; bearer key required)
payload digests are keyed (key_id 1553265890); keys are kept in ~/.config/palimpsests-keys — not with the chain, and not to be handed over with it
```

The log is the file `~/.config/palimpsests/serve.pala`. The second line is about fingerprints, and step 4 explains it.

### 2. Try a report that writes nothing

Send a call and its result with the header `X-Palimpsests-Dry-Run: 1`. The server answers what it would record, and records nothing.

```bash
curl -s http://127.0.0.1:11435/v1/pala/events \
  -H "Authorization: Bearer $PALIMPSESTS_SERVE_API_KEY" \
  -H "Content-Type: application/json" \
  -H "X-Palimpsests-Dry-Run: 1" \
  -d '{"events":[
        {"type":"tool_call","id":"c1","name":"read_file","arguments":{"path":"notes.txt"}},
        {"type":"tool_result","call_id":"c1","outcome":"ok","content":"hello"}]}'
```

```json
{"dry_run":true,"would_record":[{"record":"TOOL_CALL","tool":"read_file","source":"reported-by-client","payload_digest":true,"payload_digest_form":"keyed"},{"record":"TOOL_RESULT","outcome":"ok","source":"reported-by-client","payload_digest":true,"payload_digest_form":"keyed"}],"results":[{"id":"c1"},{"id":"c1"}]}
```

### 3. Report from your agent

Make the same request without the dry-run header, in two places in your code.

**Before the tool runs**, report the call. `id` is any string of yours that is unique for this call.

```json
{"events":[{"type":"tool_call","id":"c1","name":"read_file","arguments":{"path":"notes.txt"}}]}
```

```json
{"results":[{"id":"c1","seq":3,"record_hash":"a1550d93ebc417656a56457ef831e0bdbb12c667bf96b9380cb98a8b6ae9f248"}]}
```

**After the tool returns**, report the result under the same id.

```json
{"events":[{"type":"tool_result","call_id":"c1","outcome":"ok","content":"hello"}]}
```

`outcome` is `ok`, `error`, `timeout` or `cancelled`. Leave it out and the log says `unobserved`: your agent did not say whether the tool succeeded, so the log does not say it either.

Report the call before the tool runs, not after. If the agent stops in the middle, the log then holds a call with no result, which is what happened.

### 4. Check

```bash
palimpsests pala export ~/.config/palimpsests/serve.pala | grep '"kind_name":"TOOL_'
```

Two lines, one for the call and one for the result. Trimmed to the fields that matter:

```json
{"seq":3,"kind_name":"TOOL_CALL","source_name":"reported-by-client","payload_digest":{"form":"keyed"}}
{"seq":4,"kind_name":"TOOL_RESULT","outcome_name":"ok","source_name":"reported-by-client","payload_digest":{"form":"keyed"}}
```

- `reported-by-client` says who is speaking: your agent told the server. The server did not watch the tool run.
- `payload_digest` is a fingerprint of the arguments, and of the result. The arguments and the result themselves are not in the log.
- `keyed` means the fingerprint was made with a key that stays on your machine, in `~/.config/palimpsests-keys`. Someone who gets a copy of the log cannot test a guess against it.

In Windows PowerShell, use `Select-String` in place of `grep`.

## What is recorded, and what is not

- **Recorded:** that a tool with this name was called, when, in what order, how it ended, who reported it, and a fingerprint of what went in and what came out.
- **Not recorded:** the arguments, the result, the prompt, the model's reply. Keep those yourself if you will need to show them; the log can then prove they are the ones that were used.
- **Not recorded:** anything your agent does not report. A tool your code runs without the two calls leaves no trace. The log shows what was reported, in an order nobody can change afterwards. It cannot show that the reports were complete.
- A result for an id the server does not know is answered `{"error": "unknown call_id"}` and writes nothing.
- A request with a wrong key is refused, and the refusal itself is written to the log.

## Last checked

- palimpsests 0.16.0 from PyPI, Linux, 4 December 2026: a server started from an empty configuration; the dry run, the two reports, the unknown id and the export as on this page. The replies shown are from that run.

## Reference

- [An audit trail for AI agents: what it is and how to keep one](https://palimpsests.dev/ai-agent-audit-trail/)
- [Integrations: Claude Code, OpenCode, LiteLLM, MCP, OpenTelemetry](https://palimpsests.dev/integrations/)
- [The server's reporting routes, field by field](https://github.com/Assault-Consulting/Palimpsests/blob/v0.16.0/docs/SERVE-SURFACE.md)
