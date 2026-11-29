<!-- SPDX-FileCopyrightText: Assault Consulting -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Notes on the Linux surface check of 2026-11-29

**Who and where.** `surfaces-2026-11-29.md` was produced by the AI assistant
that works on this repository with the maintainers, in its own ephemeral Linux
sandbox — a virtual machine (`Linux 6.18.44-fc-v880`), not a machine of the
team. Same kind of environment as the checks of 2026-11-20 and 2026-11-22.

**Why this run.** Since the check of 2026-11-22 the way the serve records a
report has changed: the digest of a tool's arguments and of its result is
written keyed by default (inference profile r10; #419), with its keys in a
directory beside the configuration directory (#421). Every reporting route
goes through that code. This run repeats the check at `75c6dad`.

**What was run.**

- `main` at `75c6dad`, installed editable with the `[serve]` extra; Python
  3.13.18. The package still states version 0.15.0: the release commit
  changes that and nothing a surface depends on.
- LiteLLM 1.110.2; pydantic-ai-slim 2.71.0 with the OTLP/HTTP exporter 1.45.2;
  Claude Code 2.1.329 from npm, with no Anthropic account. **These are the
  client versions of 2026-11-22**: the sandbox's copies were not updated, so
  this run says the changed serve still takes what those clients send, and
  says nothing about newer clients.
- `python scripts/check_surfaces.py --report results/`, once. Exit code 0.

**Result.** `litellm`, `mcp`, `claude-code`, `otel`: 🟢 GREEN.

**What the check does not look at.** It counts the calls and results that
reached the chain and their source marks. It does not read which form of
payload digest a record carries; that the serve writes the keyed form by
default is held by `tests/test_writer_keyed_digest.py`, not by this run.

**Not covered.** `opencode` is ⚪ SKIP: the client is not installed in this
sandbox. Its last verdict is the GREEN on Windows in `surfaces-2026-11-22.md`
(OpenCode 1.19.6, `e44fe8f`), taken before the change above. No Codex probe
exists. No Windows or macOS run has been made at this commit.
