<!-- SPDX-FileCopyrightText: Assault Consulting -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Notes on the Windows surface check of 2026-12-25

**Who and where.** `surfaces-2026-12-25-2.md` was produced on a maintainer's
own workstation — Windows 11 Pro 10.0.26300, Python 3.12.10 — by the AI
assistant that works on this repository with the maintainers. Not a sandbox:
a real desktop, with the machine conditions noted at the end.

**Why this run.** The companion to `surfaces-2026-12-25.md` (Linux, #468).
That run closed with "No Windows or macOS run has been made at this commit";
this one is the Windows half. The change behind both is #448: a call reported
through `POST /v1/pala/events`, a hook route or OTLP is no longer closed as
`cancelled` when the serve stops.

**What was run.**

- `main` at `ba68290`, installed editable with the `[serve]` extra. The
  package states version 0.16.1: the release commit changes that and nothing
  a surface depends on.
- FastAPI 0.168.5, Starlette 1.6.0, uvicorn 0.58.0, pydantic 2.14.4,
  `opentelemetry-api` 1.46.2 — what a fresh install resolves to on this day
  on this platform. FastAPI and uvicorn are newer than the Linux run of the
  same day (0.168.4 and 0.54.0), Starlette older (1.7.0 there).
- LiteLLM 1.115.1, `mcp` 2.4.1, pydantic-ai-slim 2.84.0 and the OTLP/HTTP
  exporter 1.46.2, installed on this day. OpenCode 1.19.6 and Claude Code
  2.1.346 from npm, with no account for either. Claude Code is two patch
  versions behind the Linux run's 2.1.358.
- `python scripts/check_surfaces.py --report results/`, three times. Exit
  code 0 each time. The first run left `litellm` and `otel` at SKIP because
  their client packages were absent; the second still left `litellm` at SKIP,
  on the checker's own advice that LiteLLM needs `mcp` once a request carries
  tools. The clients were installed between runs and nothing else changed.
  The kept report is the third; the two earlier files were removed.

**Result.** `litellm`, `mcp`, `opencode`, `otel`: 🟢 GREEN.
`claude-code`: ⚪ SKIP.

**Claude Code is the one gap.** The probe refuses itself on Windows: it
cannot point the client at a temporary home without the client failing to
start a turn, and writing hooks into the real user's settings is not
something a checker may do (2026-11-02 notes). So this is a fact about the
checker on this platform, not about the surface, and not a pass. The surface
is GREEN on Linux at the same commit.

**What the check does not look at.** It counts the calls and results that
reached the chain and their source marks. No probe stops the serve while a
reported call is open, so the change of #448 itself is held by its tests,
not by this run; this run says the routes still take what these clients
send on Windows.

**Machine conditions.** Smart App Control is `On` and
`CodeIntegrityPolicyEnforcementStatus` is 2 on this machine, which blocks
the generated `palimpsests.exe` console script. Every probe here drives the
serve in-process through Python, so no probe needed that script and none
was blocked. A user on such a machine calling the CLI by its `.exe` is not
covered by this run.

**Not covered.** No Codex probe exists. No macOS run has been made at this
commit.
