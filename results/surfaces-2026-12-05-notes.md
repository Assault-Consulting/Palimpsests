<!-- SPDX-FileCopyrightText: Assault Consulting -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Notes on the Linux surface check of 2026-12-05

**Who and where.** `surfaces-2026-12-05.md` was produced by the AI assistant
that works on this repository with the maintainers, in its own ephemeral Linux
sandbox — a virtual machine (`Linux 6.18.44-fc-v1252`), not a machine of the
team. Same kind of environment as the check of 2026-11-29.

**Why this run.** Two things changed since the checks of 2026-11-29 and
2026-11-30:

- `POST /v1/pala/events` digests a result whose `content` is not a string in
  its canonical form (#433). A string `content` is digested as before.
- The web framework under every route. On 4 December 2026 FastAPI 0.165.1
  and `opentelemetry-api` 1.46.0 together answered every request with 500;
  both were fixed within a day, and the `serve` extra now excludes
  `opentelemetry-api` 1.46.0 (#437). This run is the first check on the
  fixed releases.

**What was run.**

- `main` at `4ca68ea`, installed editable with the `[serve]` extra; Python
  3.13.18. The package still states version 0.16.0: the release commit
  changes that and nothing a surface depends on.
- FastAPI 0.165.2, Starlette 1.10.0, uvicorn 0.54.0, `opentelemetry-api`
  1.46.1 — what a fresh install resolves to on this day.
- LiteLLM 1.110.2 and pydantic-ai-slim 2.71.0, **the versions of
  2026-11-22**: not updated. The OTLP/HTTP exporter is 1.46.1, updated with
  `opentelemetry-api`. Claude Code 2.1.337 from npm, with no Anthropic
  account.
- `python scripts/check_surfaces.py --report results/`, once. Exit code 0.

**Result.** `litellm`, `mcp`, `claude-code`, `otel`: 🟢 GREEN.

**What the check does not look at.** It counts the calls and results that
reached the chain and their source marks. No probe sends a result that is
not a string, so the change of #433 itself is held by its tests, not by this
run; this run says the routes still take what these clients send.

**Not covered.** `opencode` is ⚪ SKIP: the client is not installed in this
sandbox. Its last verdict is the GREEN on Windows in `surfaces-2026-11-30.md`
(OpenCode 1.19.6), taken before both changes above. No Codex probe exists.
No Windows or macOS run has been made at this commit.
