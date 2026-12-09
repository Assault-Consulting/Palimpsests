<!--
SPDX-FileCopyrightText: Assault Consulting
SPDX-License-Identifier: Apache-2.0
-->

# The serve's HTTP surface

What `palimpsests serve` answers over HTTP, and how far each part of it
can be relied on. The reading surface has its own contract
([INTEGRATION-SURFACE.md](INTEGRATION-SURFACE.md)), and so has the writer
([WRITER-SURFACE.md](WRITER-SURFACE.md)); this is the third: the routes an
integration posts to.

The routes are not of one kind, so they do not share one promise.

| Routes | Class | Why |
|---|---|---|
| `POST /v1/pala/events`, `POST /v1/pala/hooks/claude`, `POST /v1/pala/hooks/codex`, the bearer check, the dry run, `GET /v1/pala/status`, `palimpsests doctor --json` | **public** (since 0.15) | The project's own protocol. Every integration it ships posts here |
| `POST /v1/traces` | **provisional** (since 0.15) | It reads another project's schema — the OpenTelemetry GenAI conventions — which is itself still changing |
| `POST /v1/chat/completions`, `GET /v1/models` | **compatibility** | They follow the OpenAI API. What is promised is what this document states, not that API as a whole |

**Public** and **provisional** mean what they mean in
[INTEGRATION-SURFACE.md](INTEGRATION-SURFACE.md): a public part breaks
only with a minor version bump and a changelog entry naming the break,
and from 1.0 not within a major; a provisional part may change in a minor
release, named in the changelog. Everywhere below, a JSON object is
**open**: a release may add a key, and a client ignores a key it does not
know. `tests/test_serve_surface.py` holds the public part to this
document.

Not part of any class: the wording of an error `message`, log lines, and
anything this document does not state.

## Authentication

With `--api-key` (or `PALIMPSESTS_SERVE_API_KEY`), every route requires
`Authorization: Bearer <key>`. Anything else is answered

```
401  {"error": {"message": "…", "type": "invalid_request_error", "code": "invalid_api_key"}}
```

Without a key the serve answers every request and reports
`"auth_required": false` in its status. That is a serve for one machine;
see [SECURITY.md](../SECURITY.md).

A refusal is counted (below). On a reporting route it is also recorded
on the chain (since 0.15, inference profile r9): the first refusal on a
route in a run at once, as a `REPORTS_REFUSED` record with the route and
the counts, and the counts once more when the serve stops. The same
holds for a report that was read and rejected — a body that is not a
report the route takes, or one that broke the handler: the first on a
route at once, the count in the same record. At most three records per
route per run — they are caused by requests that failed, so they must not
be a way to grow the chain. Nothing of the refused or rejected request is
recorded. A refusal on a route that is not a reporting route is written
nowhere.

## Reporting tool events — `POST /v1/pala/events`

For a client that runs its own tools and tells the serve about them.
Each call and each result becomes one record, marked
`reported-by-client`.

Request:

```json
{"events": [
  {"type": "tool_call",   "id": "c1", "name": "read_file", "arguments": {"path": "a.txt"}},
  {"type": "tool_result", "call_id": "c1", "outcome": "ok", "content": "…"}
]}
```

| Event | Field | |
|---|---|---|
| `tool_call` | `id` | required — the client's own id for the call |
| | `name` | required — the tool |
| | `arguments` | optional — digested by the serve (RFC 8785 canonical JSON, then SHA-256), never stored |
| | `args_digest` | optional, hex — a digest the client computed; used as given, instead of `arguments` |
| `tool_result` | `call_id` | required — the `id` of a call reported earlier |
| | `outcome` | optional — `ok`, `error`, `timeout`, `cancelled`, `unobserved`. **Absent means `unobserved`**: a client that does not state success has not stated it |
| | `content` | optional — digested, never stored. A **string** is digested as its UTF-8 bytes (check it with `pala payload-check --raw`); **any other JSON value** in its RFC 8785 canonical form, as `arguments` are. Before 0.16.1 a value that was not a string was digested as this implementation's own text of it, which a checker could not reproduce |
| | `result_digest` | optional, hex — used as given, instead of `content` |

Reply, `200`:

```json
{"results": [
  {"id": "c1", "seq": 12, "record_hash": "…"},
  {"id": "c1", "record_hash": "…"}
]}
```

One entry per event, in order. An event that could not be recorded has
`error` in place of `record_hash`, and the events around it are recorded
all the same: the chain is append-only, so a batch is not all-or-nothing
and there is no unwriting. A result whose `call_id` is unknown, or whose
`outcome` is not one of the five, is such an entry; the call stays open.

`400` when the body is not JSON, is not one object, repeats a key, or
when `events` is not a non-empty list. `503` when the serve has no audit
chain.

**A value that has no digest.** `arguments` are digested as RFC 8785
canonical JSON, and some values have no such form: NaN or an infinity, a
string with an unpaired surrogate, an integer beyond ±(2^53 − 1), an
object that gives a key more than once, nesting deeper than 128
(inference profile §11). The event is then recorded **without a digest**
of either form
— it is not refused, and the reply does not differ. This holds on every
reporting route. Where the repeated key is in an event itself rather
than in its `arguments` — two `id`, two `name` — that event is refused
with an `error` entry, and its neighbours land.

## Agent hooks — `POST /v1/pala/hooks/claude`, `POST /v1/pala/hooks/codex`

The body is the hook event as the agent sends it (the Claude Code hook
schema, which Codex shares). A body that is not JSON, is not an object,
or repeats one of its own keys is answered `400`. Read from it: `hook_event_name`, `tool_name`,
`tool_use_id`, and — digested, never stored — `tool_input` and the tool's
response.

| `hook_event_name` | Recorded as |
|---|---|
| `PreToolUse` | a tool call |
| `PostToolUse` | its result — `ok` from Claude Code; `unobserved` from Codex, which sends this event for a failure too |
| `PostToolUseFailure` | its result, `error` — Claude Code only |
| any other | accepted, not recorded |

**The reply never carries a decision.** It is `200 {}`, so the tool
always proceeds: the serve records, it does not gate. An event delivered
twice is answered `200 {}` and recorded once.

`400` for a body that is not an object, a tool event without `tool_name`
and `tool_use_id`, or a `PostToolUseFailure` on the Codex route. `503`
when the serve has no audit chain.

## How arguments and results are digested — keyed, since 0.16

On every reporting route a tool's arguments and its result are digested
and never stored. Since 0.16 the digest on the chain is **keyed**
(inference profile r10, §12): taken under a key derived for the one
record from a segment key that the serve keeps outside the chain. Whoever
holds the chain and not the keys cannot confirm a guessed value, and the
same value in two records gives unrelated digests. A report, and the
reply to it, are the same in either form.

| Variable | Default | |
|---|---|---|
| `PALIMPSESTS_AUDIT_PAYLOAD_DIGEST` | `keyed` | `plain` writes the unkeyed SHA-256 that 0.15 wrote; anything else stops the serve |
| `PALIMPSESTS_AUDIT_PAYLOAD_KEYS` | the directory beside the configuration directory, named after it with `-keys` (`~/.config/palimpsests-keys`) | the directory of the keys; the serve does not start if it is the chain's own or lies inside it |

- **One key per segment**, in a file of its own, readable by the owner
  only. A cut takes a new key; a restart on the same segment uses the
  same one.
- **The serve says which form it writes**: one line as it starts, with
  the `key_id` in use and the directory of the keys; `payload_digest` in
  the status; and `palimpsests doctor`, which also checks that the key
  file is there and not readable by others (`payload_digest_keyed`,
  `payload_digest_plain`, `payload_key_missing`,
  `payload_key_readable_by_others`).
- **A key that is gone.** If the key of the segment being continued is
  not in the store at start, the serve goes on under a new key and a new
  `key_id`. Digests under the old one can then be checked by no one.
- **Proving one record, destroying a key.** `palimpsests pala
  payload-key` prints the key of one record for its owner to hand over,
  `pala payload-check` checks a value against a record, and
  `pala payload-shred` destroys a segment's key and writes `KEY_SHRED` —
  with the serve stopped ([RETENTION.md](RETENTION.md) §5). A destruction
  that was interrupted before its record is noted when the serve next
  starts.
- **The keys are not part of the chain, and not in its directory.**
  They are kept beside the configuration directory, so a copy or a
  backup of that directory carries none; neither does `palimpsests pala
  bundle`. Back the key directory up on its own.
- A chain may hold both forms — records written before 0.16, or under
  `plain`, beside keyed ones. Each record says which it carries.

## The dry run — `X-Palimpsests-Dry-Run: 1`

On any of the four reporting routes, this header runs the same bearer
check and the same parsing and **writes nothing**: not to the chain, not
to the open calls, not to the accepted counters. The reply says what
would have been recorded:

```json
{"dry_run": true,
 "would_record": [{"record": "TOOL_CALL", "tool": "read_file",
                   "source": "reported-by-client", "payload_digest": true,
                   "payload_digest_form": "keyed"}],
 "results": [{"id": "c1"}]}
```

`would_record` entries carry `record` (`TOOL_CALL` or `TOOL_RESULT`),
`source` (`reported-by-client`, or `derived-from-telemetry` on the traces
route), `payload_digest` (whether a digest would be kept),
`payload_digest_form` (`keyed` or `plain`, the form it would be kept in;
`null` when there would be none — since 0.16), and `tool` or `outcome`. There is no `seq` and no `record_hash`: nothing was written
to refer to. The hook routes add `reply`, the reply the agent would have
had.

It exists so that checking an integration never puts a call on the chain
that nobody made.

## What reached the serve — `GET /v1/pala/status`

```json
{"format": "pala-serve-status/1",
 "auth_required": true,
 "ingest": {"/v1/pala/events": {"accepted": 3,
                               "refused": {"empty_bearer": 0, "wrong_bearer": 1},
                               "rejected": 0, "dry_run": 2,
                               "last_accepted_ns": 1790000000000000000,
                               "last_refused_ns": null}},
 "pending_calls": 1,
 "chain": {"records": 41, "head": "…", "durability": "record",
           "segment": "serve.pala", "rotation": null,
           "payload_digest": {"mode": "keyed", "key_id": 2890543011,
                              "keys": "/home/me/.config/palimpsests-keys"}}}
```

- `ingest` has one entry per reporting route. `accepted`, `rejected`
  (answered with another error) and `dry_run` count requests, not
  records. `refused` separates an empty bearer from a wrong one: an
  agent's hook that names an environment variable it is not allowed to
  read sends an empty one, silently.
- `pending_calls` — calls reported with no result yet.
- `chain` — `null` when the serve has no audit chain; otherwise its
  length, its head, and when a record is on stable storage
  ([WRITER-SURFACE.md](WRITER-SURFACE.md) §4). The head is the head *now*:
  stopping the serve writes one more record (`WRITER_CLOSE`), and the
  serve prints the closing head as it stops. That one is the head to
  anchor. `segment` is the file being written and `rotation` the policy
  the chain is cut by — `{"max_bytes": 16777216, "retention_s": 15552000}`,
  the thresholds that are set — or `null` when it is not cut
  (since 0.15; [RETENTION.md](RETENTION.md) §3). `payload_digest` is the
  form a tool's arguments and result are digested in (since 0.16):
  `{"mode": "plain"}`, or `keyed` with the `key_id` of the key of the
  segment being written and the directory the keys are kept in. It never
  carries a key.

Behind the same bearer as every route. It reads state and writes
nothing. `pala-serve-status/1` is open to added keys and added routes.

## The integration check — `palimpsests doctor <integration> --json`

```json
{"format": "pala-doctor/1", "integration": "claude-code", "ok": false,
 "findings": [{"level": "fail", "code": "claude_allowed_env_missing",
               "message": "…", "fix": "…"}]}
```

`level` is `ok`, `warn` or `fail`; `ok` at the top is false when any
finding failed, and the command then exits 1. `code` is the field to
branch on, from an open vocabulary; `message` and `fix` are sentences.

## Provisional — `POST /v1/traces`

OTLP/HTTP trace export, JSON or protobuf, optionally gzip. Only
`execute_tool` spans are recorded, one call and one result each, marked
`derived-from-telemetry` (until 0.15: `reported-by-client`); the rest of a
trace is accepted and not kept — this
is not a trace backend. Tool spans that cannot be recorded are reported as
OTLP `partialSuccess`, not as an error, so an exporter does not retry what
will never be recorded. Protobuf needs the `[serve]` extra.

Provisional because the attribute names it reads are those of the
OpenTelemetry GenAI semantic conventions, which are not yet stable; a
span of an unknown convention version is recorded with the version
marked.

## Compatibility — `POST /v1/chat/completions`, `GET /v1/models`

The request and response shapes are the OpenAI API's, to the extent a
client of that API needs for chat with tools and streaming. What this
project promises about them is its own part: with an audit chain
configured, a tool call the model emits and a tool result the next
request carries are recorded as parsed from the wire, and a call with no
result at shutdown is closed as `cancelled`: the conversation this serve
carried is over. That holds for these calls only. A call a client
reported through `/v1/pala/events`, a hook route or OTLP runs in another
process, and the serve stopping says nothing about it: no result is
written, the call stays in the chain without one, and a reader notes it
(`tool_call_unanswered`). Until 0.17 such a call was closed as
`cancelled` too. Which fields of the OpenAI
API are honoured is not a contract.
