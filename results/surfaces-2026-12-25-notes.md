<!-- SPDX-FileCopyrightText: Assault Consulting -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Notes on the Linux surface check of 2026-12-25

**Who and where.** `surfaces-2026-12-25.md` was produced by the AI assistant
that works on this repository with the maintainers, in its own ephemeral Linux
sandbox — a virtual machine (`Linux 6.18.44-fc-v5705`), not a machine of the
team. Same kind of environment as the checks of 2026-11-29 and 2026-12-05.

**Why this run.** One thing that receives client reports changed since the
checks of 2026-12-05 and 2026-12-06: a call reported through
`POST /v1/pala/events`, a hook route or OTLP is no longer closed as
`cancelled` when the serve stops (#448). The run is made before the release
that carries that change.

**What was run.**

- `main` at `c098d55`, installed editable with the `[serve]` extra; Python
  3.13.18. The package still states version 0.16.1: the release commit
  changes that and nothing a surface depends on.
- FastAPI 0.168.4, Starlette 1.7.0, uvicorn 0.54.0, `opentelemetry-api`
  1.46.2 — what a fresh install resolves to on this day.
- LiteLLM 1.115.1, pydantic-ai-slim 2.84.0 and the OTLP/HTTP exporter
  1.46.2, installed on this day. Claude Code 2.1.358 and OpenCode 1.19.6
  from npm, with no account for either.
- `python scripts/check_surfaces.py --report results/`, once. Exit code 0.

**Result.** `litellm`, `mcp`, `opencode`, `claude-code`, `otel`: 🟢 GREEN.

**OpenCode.** This is the first Linux run with the client installed. The
sandbox's network does not allow `models.opencode.ai`, which the client
contacts at startup; the client started and delivered its call and result
all the same. One record with source 0 was not judged, as the detail says.

**What the check does not look at.** It counts the calls and results that
reached the chain and their source marks. No probe stops the serve while a
reported call is open, so the change of #448 itself is held by its tests,
not by this run; this run says the routes still take what these clients
send.

**Not covered.** No Codex probe exists. No Windows or macOS run has been
made at this commit.
