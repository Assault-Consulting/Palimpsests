<!-- SPDX-FileCopyrightText: Assault Consulting -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Compatibility

Which client versions were checked against which integration, on what
machine, when, and with what result. **Generated** by
`scripts/build_compatibility.py` from the surface checker's dated reports
in `results/` and the real-traffic run records; do not edit by hand.

Read it as evidence, not as a promise. A row says what one check on one
machine showed on one date. ⚪ SKIP means the surface was not checked, and
🟠 ERROR means the checker failed; neither is a pass. How the checker
works and what its states mean: [`docs/SURFACE-CHECKER.md`](../docs/SURFACE-CHECKER.md).

## Surface checks

One probe per client, against a stand-in model: does the client's surface
still deliver a call and its result with the expected mark.

| Integration | Client version | Machine | Date | State | Checker's detail | Report |
|---|---|---|---|---|---|---|
| litellm | 1.115.1 | Windows 11 10.0.26300, Python 3.12.10, palimpsests 0.16.1 (git ba68290) | 2026-12-25 | 🟢 GREEN | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-12-25-2.md](../results/surfaces-2026-12-25-2.md) |
| mcp | stdio / JSON-RPC 2.0 | Windows 11 10.0.26300, Python 3.12.10, palimpsests 0.16.1 (git ba68290) | 2026-12-25 | 🟢 GREEN | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-12-25-2.md](../results/surfaces-2026-12-25-2.md) |
| opencode | 1.19.6 | Windows 11 10.0.26300, Python 3.12.10, palimpsests 0.16.1 (git ba68290) | 2026-12-25 | 🟢 GREEN | 1 call(s), 1 result(s), sources [0, 1]; not judged: 1 record(s) with source 0 | [surfaces-2026-12-25-2.md](../results/surfaces-2026-12-25-2.md) |
| claude-code | 2.1.346 (Claude Code) | Windows 11 10.0.26300, Python 3.12.10, palimpsests 0.16.1 (git ba68290) | 2026-12-25 | ⚪ SKIP | not isolable on Windows yet — the client cannot be pointed at a temporary home without failing to start a turn; not evidence about the surface (see run R1 for a manual check) | [surfaces-2026-12-25-2.md](../results/surfaces-2026-12-25-2.md) |
| otel | pydantic-ai 2.84.0, otlp-http 1.46.2 | Windows 11 10.0.26300, Python 3.12.10, palimpsests 0.16.1 (git ba68290) | 2026-12-25 | 🟢 GREEN | 1 call(s), 1 result(s), sources [2] | [surfaces-2026-12-25-2.md](../results/surfaces-2026-12-25-2.md) |
| litellm | 1.115.1 | Linux 6.18.44-fc-v5705, Python 3.13.18, palimpsests 0.16.1 (git c098d55) | 2026-12-25 | 🟢 GREEN | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-12-25.md](../results/surfaces-2026-12-25.md) |
| mcp | stdio / JSON-RPC 2.0 | Linux 6.18.44-fc-v5705, Python 3.13.18, palimpsests 0.16.1 (git c098d55) | 2026-12-25 | 🟢 GREEN | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-12-25.md](../results/surfaces-2026-12-25.md) |
| opencode | 1.19.6 | Linux 6.18.44-fc-v5705, Python 3.13.18, palimpsests 0.16.1 (git c098d55) | 2026-12-25 | 🟢 GREEN | 1 call(s), 1 result(s), sources [0, 1]; not judged: 1 record(s) with source 0 | [surfaces-2026-12-25.md](../results/surfaces-2026-12-25.md) |
| claude-code | 2.1.358 (Claude Code) | Linux 6.18.44-fc-v5705, Python 3.13.18, palimpsests 0.16.1 (git c098d55) | 2026-12-25 | 🟢 GREEN | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-12-25.md](../results/surfaces-2026-12-25.md) |
| otel | pydantic-ai 2.84.0, otlp-http 1.46.2 | Linux 6.18.44-fc-v5705, Python 3.13.18, palimpsests 0.16.1 (git c098d55) | 2026-12-25 | 🟢 GREEN | 1 call(s), 1 result(s), sources [2] | [surfaces-2026-12-25.md](../results/surfaces-2026-12-25.md) |
| litellm | 1.110.2 | Windows 11 10.0.26300, Python 3.12.10, palimpsests 0.16.0 (git 569b7ed) | 2026-12-06 | 🟢 GREEN [1] | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-12-06.md](../results/surfaces-2026-12-06.md) |
| mcp | stdio / JSON-RPC 2.0 | Windows 11 10.0.26300, Python 3.12.10, palimpsests 0.16.0 (git 569b7ed) | 2026-12-06 | 🟢 GREEN | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-12-06.md](../results/surfaces-2026-12-06.md) |
| opencode | 1.19.6 | Windows 11 10.0.26300, Python 3.12.10, palimpsests 0.16.0 (git 569b7ed) | 2026-12-06 | 🟢 GREEN [2] | 1 call(s), 1 result(s), sources [0, 1]; not judged: 1 record(s) with source 0 | [surfaces-2026-12-06.md](../results/surfaces-2026-12-06.md) |
| claude-code | 2.1.330 (Claude Code) | Windows 11 10.0.26300, Python 3.12.10, palimpsests 0.16.0 (git 569b7ed) | 2026-12-06 | ⚪ SKIP [3] | not isolable on Windows yet — the client cannot be pointed at a temporary home without failing to start a turn; not evidence about the surface (see run R1 for a manual check) | [surfaces-2026-12-06.md](../results/surfaces-2026-12-06.md) |
| otel | pydantic-ai 2.79.0, otlp-http 1.46.1 | Windows 11 10.0.26300, Python 3.12.10, palimpsests 0.16.0 (git 569b7ed) | 2026-12-06 | 🟢 GREEN | 1 call(s), 1 result(s), sources [2] | [surfaces-2026-12-06.md](../results/surfaces-2026-12-06.md) |
| litellm | 1.110.2 | Linux 6.18.44-fc-v1252, Python 3.13.18, palimpsests 0.16.0 (git 4ca68ea) | 2026-12-05 | 🟢 GREEN | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-12-05.md](../results/surfaces-2026-12-05.md) |
| mcp | stdio / JSON-RPC 2.0 | Linux 6.18.44-fc-v1252, Python 3.13.18, palimpsests 0.16.0 (git 4ca68ea) | 2026-12-05 | 🟢 GREEN | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-12-05.md](../results/surfaces-2026-12-05.md) |
| opencode | — | Linux 6.18.44-fc-v1252, Python 3.13.18, palimpsests 0.16.0 (git 4ca68ea) | 2026-12-05 | ⚪ SKIP | opencode not on PATH | [surfaces-2026-12-05.md](../results/surfaces-2026-12-05.md) |
| claude-code | 2.1.337 (Claude Code) | Linux 6.18.44-fc-v1252, Python 3.13.18, palimpsests 0.16.0 (git 4ca68ea) | 2026-12-05 | 🟢 GREEN | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-12-05.md](../results/surfaces-2026-12-05.md) |
| otel | pydantic-ai 2.71.0, otlp-http 1.46.1 | Linux 6.18.44-fc-v1252, Python 3.13.18, palimpsests 0.16.0 (git 4ca68ea) | 2026-12-05 | 🟢 GREEN | 1 call(s), 1 result(s), sources [2] | [surfaces-2026-12-05.md](../results/surfaces-2026-12-05.md) |
| litellm | — | Windows 11 10.0.26200, Python 3.12.10, palimpsests 0.15.0 (git e7ac86f) | 2026-11-30 | ⚪ SKIP [4] | litellm not installed | [surfaces-2026-11-30.md](../results/surfaces-2026-11-30.md) |
| mcp | stdio / JSON-RPC 2.0 | Windows 11 10.0.26200, Python 3.12.10, palimpsests 0.15.0 (git e7ac86f) | 2026-11-30 | 🟢 GREEN | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-30.md](../results/surfaces-2026-11-30.md) |
| opencode | 1.19.6 | Windows 11 10.0.26200, Python 3.12.10, palimpsests 0.15.0 (git e7ac86f) | 2026-11-30 | 🟢 GREEN [5] | 1 call(s), 1 result(s), sources [0, 1]; not judged: 1 record(s) with source 0 | [surfaces-2026-11-30.md](../results/surfaces-2026-11-30.md) |
| claude-code | 2.1.330 (Claude Code) | Windows 11 10.0.26200, Python 3.12.10, palimpsests 0.15.0 (git e7ac86f) | 2026-11-30 | ⚪ SKIP [6] | not isolable on Windows yet — the client cannot be pointed at a temporary home without failing to start a turn; not evidence about the surface (see run R1 for a manual check) | [surfaces-2026-11-30.md](../results/surfaces-2026-11-30.md) |
| otel | pydantic-ai 2.71.0, otlp-http 1.45.2 | Windows 11 10.0.26200, Python 3.12.10, palimpsests 0.15.0 (git e7ac86f) | 2026-11-30 | 🟢 GREEN | 1 call(s), 1 result(s), sources [2] | [surfaces-2026-11-30.md](../results/surfaces-2026-11-30.md) |
| litellm | 1.110.2 | Linux 6.18.44-fc-v880, Python 3.13.18, palimpsests 0.15.0 (git 75c6dad) | 2026-11-29 | 🟢 GREEN | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-29.md](../results/surfaces-2026-11-29.md) |
| mcp | stdio / JSON-RPC 2.0 | Linux 6.18.44-fc-v880, Python 3.13.18, palimpsests 0.15.0 (git 75c6dad) | 2026-11-29 | 🟢 GREEN | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-29.md](../results/surfaces-2026-11-29.md) |
| opencode | — | Linux 6.18.44-fc-v880, Python 3.13.18, palimpsests 0.15.0 (git 75c6dad) | 2026-11-29 | ⚪ SKIP | opencode not on PATH | [surfaces-2026-11-29.md](../results/surfaces-2026-11-29.md) |
| claude-code | 2.1.329 (Claude Code) | Linux 6.18.44-fc-v880, Python 3.13.18, palimpsests 0.15.0 (git 75c6dad) | 2026-11-29 | 🟢 GREEN | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-29.md](../results/surfaces-2026-11-29.md) |
| otel | pydantic-ai 2.71.0, otlp-http 1.45.2 | Linux 6.18.44-fc-v880, Python 3.13.18, palimpsests 0.15.0 (git 75c6dad) | 2026-11-29 | 🟢 GREEN | 1 call(s), 1 result(s), sources [2] | [surfaces-2026-11-29.md](../results/surfaces-2026-11-29.md) |
| litellm | 1.110.2 | Linux 6.18.44-fc-v726, Python 3.13.18, palimpsests 0.14.1 (git 09c6f59) | 2026-11-22 | 🟢 GREEN [7] | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-22-2.md](../results/surfaces-2026-11-22-2.md) |
| mcp | stdio / JSON-RPC 2.0 | Linux 6.18.44-fc-v726, Python 3.13.18, palimpsests 0.14.1 (git 09c6f59) | 2026-11-22 | 🟢 GREEN [7] | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-22-2.md](../results/surfaces-2026-11-22-2.md) |
| opencode | — | Linux 6.18.44-fc-v726, Python 3.13.18, palimpsests 0.14.1 (git 09c6f59) | 2026-11-22 | ⚪ SKIP [8] | opencode not on PATH | [surfaces-2026-11-22-2.md](../results/surfaces-2026-11-22-2.md) |
| claude-code | 2.1.329 (Claude Code) | Linux 6.18.44-fc-v726, Python 3.13.18, palimpsests 0.14.1 (git 09c6f59) | 2026-11-22 | 🟢 GREEN [7] | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-22-2.md](../results/surfaces-2026-11-22-2.md) |
| otel | pydantic-ai 2.71.0, otlp-http 1.45.2 | Linux 6.18.44-fc-v726, Python 3.13.18, palimpsests 0.14.1 (git 09c6f59) | 2026-11-22 | 🟢 GREEN [7] | 1 call(s), 1 result(s), sources [2] | [surfaces-2026-11-22-2.md](../results/surfaces-2026-11-22-2.md) |
| litellm | — | Windows 11 10.0.26200, Python 3.12.10, palimpsests 0.14.1 (git e44fe8f) | 2026-11-22 | ⚪ SKIP [9] | litellm not installed | [surfaces-2026-11-22.md](../results/surfaces-2026-11-22.md) |
| mcp | stdio / JSON-RPC 2.0 | Windows 11 10.0.26200, Python 3.12.10, palimpsests 0.14.1 (git e44fe8f) | 2026-11-22 | 🟢 GREEN | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-22.md](../results/surfaces-2026-11-22.md) |
| opencode | 1.19.6 | Windows 11 10.0.26200, Python 3.12.10, palimpsests 0.14.1 (git e44fe8f) | 2026-11-22 | 🟢 GREEN | 1 call(s), 1 result(s), sources [0, 1]; not judged: 1 record(s) with source 0 | [surfaces-2026-11-22.md](../results/surfaces-2026-11-22.md) |
| claude-code | 2.1.330 (Claude Code) | Windows 11 10.0.26200, Python 3.12.10, palimpsests 0.14.1 (git e44fe8f) | 2026-11-22 | ⚪ SKIP [10] | not isolable on Windows yet — the client cannot be pointed at a temporary home without failing to start a turn; not evidence about the surface (see run R1 for a manual check) | [surfaces-2026-11-22.md](../results/surfaces-2026-11-22.md) |
| otel | pydantic-ai 2.71.0, otlp-http 1.45.2 | Windows 11 10.0.26200, Python 3.12.10, palimpsests 0.14.1 (git e44fe8f) | 2026-11-22 | 🟢 GREEN | 1 call(s), 1 result(s), sources [2] | [surfaces-2026-11-22.md](../results/surfaces-2026-11-22.md) |
| litellm | 1.110.2 | Linux 6.18.44-fc-v726, Python 3.13.18, palimpsests 0.14.1 (git f9ed15f) | 2026-11-20 | 🟢 GREEN [11] | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-20-2.md](../results/surfaces-2026-11-20-2.md) |
| mcp | stdio / JSON-RPC 2.0 | Linux 6.18.44-fc-v726, Python 3.13.18, palimpsests 0.14.1 (git f9ed15f) | 2026-11-20 | 🟢 GREEN [11] | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-20-2.md](../results/surfaces-2026-11-20-2.md) |
| claude-code | 2.1.329 (Claude Code) | Linux 6.18.44-fc-v726, Python 3.13.18, palimpsests 0.14.1 (git f9ed15f) | 2026-11-20 | 🟢 GREEN [11] | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-20-2.md](../results/surfaces-2026-11-20-2.md) |
| otel | pydantic-ai 2.71.0, otlp-http 1.45.2 | Linux 6.18.44-fc-v726, Python 3.13.18, palimpsests 0.14.1 (git f9ed15f) | 2026-11-20 | 🟢 GREEN [11] | 1 call(s), 1 result(s), sources [2] | [surfaces-2026-11-20-2.md](../results/surfaces-2026-11-20-2.md) |
| litellm | 1.110.2 | Linux 6.18.44-fc-v726, Python 3.13.18, palimpsests 0.14.1 (git f9ed15f) | 2026-11-20 | 🟢 GREEN [11] | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-20.md](../results/surfaces-2026-11-20.md) |
| mcp | stdio / JSON-RPC 2.0 | Linux 6.18.44-fc-v726, Python 3.13.18, palimpsests 0.14.1 (git f9ed15f) | 2026-11-20 | 🟢 GREEN [11] | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-20.md](../results/surfaces-2026-11-20.md) |
| claude-code | 2.1.329 (Claude Code) | Linux 6.18.44-fc-v726, Python 3.13.18, palimpsests 0.14.1 (git f9ed15f) | 2026-11-20 | 🔴 RED [12] | 0 call(s), 0 result(s), sources [] | [surfaces-2026-11-20.md](../results/surfaces-2026-11-20.md) |
| otel | pydantic-ai 2.71.0, otlp-http 1.45.2 | Linux 6.18.44-fc-v726, Python 3.13.18, palimpsests 0.14.1 (git f9ed15f) | 2026-11-20 | 🟢 GREEN [11] | 1 call(s), 1 result(s), sources [2] | [surfaces-2026-11-20.md](../results/surfaces-2026-11-20.md) |
| litellm | 1.106.6 | Windows 11 10.0.26200, Python 3.12.10, palimpsests 0.14.0 (git 02537ba) | 2026-11-14 | 🟢 GREEN | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-14.md](../results/surfaces-2026-11-14.md) |
| mcp | stdio / JSON-RPC 2.0 | Windows 11 10.0.26200, Python 3.12.10, palimpsests 0.14.0 (git 02537ba) | 2026-11-14 | 🟢 GREEN | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-14.md](../results/surfaces-2026-11-14.md) |
| opencode | 1.18.31 | Windows 11 10.0.26200, Python 3.12.10, palimpsests 0.14.0 (git 02537ba) | 2026-11-14 | 🟢 GREEN | 1 call(s), 1 result(s), sources [0, 1]; not judged: 1 record(s) with source 0 | [surfaces-2026-11-14.md](../results/surfaces-2026-11-14.md) |
| claude-code | 2.1.310 (Claude Code) | Windows 11 10.0.26200, Python 3.12.10, palimpsests 0.14.0 (git 02537ba) | 2026-11-14 | ⚪ SKIP | not isolable on Windows yet — the client cannot be pointed at a temporary home without failing to start a turn; not evidence about the surface (see run R1 for a manual check) | [surfaces-2026-11-14.md](../results/surfaces-2026-11-14.md) |
| otel | pydantic-ai 2.64.0, otlp-http 1.45.2 | Windows 11 10.0.26200, Python 3.12.10, palimpsests 0.14.0 (git 02537ba) | 2026-11-14 | 🟢 GREEN | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-14.md](../results/surfaces-2026-11-14.md) |
| litellm | 1.109.1 | Linux 6.18.44-fc-v445, Python 3.12.3, palimpsests 0.14.0 (git 7b81e29) | 2026-11-13 | 🟢 GREEN [13] | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-13.md](../results/surfaces-2026-11-13.md) |
| mcp | stdio / JSON-RPC 2.0 | Linux 6.18.44-fc-v445, Python 3.12.3, palimpsests 0.14.0 (git 7b81e29) | 2026-11-13 | 🟢 GREEN [13] | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-13.md](../results/surfaces-2026-11-13.md) |
| claude-code | 2.1.319 (Claude Code) | Linux 6.18.44-fc-v445, Python 3.12.3, palimpsests 0.14.0 (git 7b81e29) | 2026-11-13 | 🟢 GREEN [13] | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-13.md](../results/surfaces-2026-11-13.md) |
| otel | pydantic-ai 2.68.0, otlp-http 1.45.2 | Linux 6.18.44-fc-v445, Python 3.12.3, palimpsests 0.14.0 (git 7b81e29) | 2026-11-13 | 🟢 GREEN [13] | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-13.md](../results/surfaces-2026-11-13.md) |
| claude-code | 2.1.319 (Claude Code) | Linux 6.18.44-fc-v310, Python 3.12.3, palimpsests 0.13.1 (git 79d07c1) | 2026-11-08 | 🟢 GREEN [14] | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-08.md](../results/surfaces-2026-11-08.md) |
| litellm | 1.106.6 | Windows 11 10.0.26200, Python 3.12.10, palimpsests 0.13.1 | 2026-11-07 | 🟢 GREEN | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-07.md](../results/surfaces-2026-11-07.md) |
| mcp | stdio / JSON-RPC 2.0 | Windows 11 10.0.26200, Python 3.12.10, palimpsests 0.13.1 | 2026-11-07 | 🟢 GREEN | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-07.md](../results/surfaces-2026-11-07.md) |
| opencode | 1.18.31 | Windows 11 10.0.26200, Python 3.12.10, palimpsests 0.13.1 | 2026-11-07 | 🟢 GREEN | 1 call(s), 1 result(s), sources [0, 1]; not judged: 1 record(s) with source 0 | [surfaces-2026-11-07.md](../results/surfaces-2026-11-07.md) |
| claude-code | 2.1.310 (Claude Code) | Windows 11 10.0.26200, Python 3.12.10, palimpsests 0.13.1 | 2026-11-07 | ⚪ SKIP | not isolable on Windows yet — the client cannot be pointed at a temporary home without failing to start a turn; not evidence about the surface (see run R1 for a manual check) | [surfaces-2026-11-07.md](../results/surfaces-2026-11-07.md) |
| otel | pydantic-ai 2.64.0, otlp-http 1.45.2 | Windows 11 10.0.26200, Python 3.12.10, palimpsests 0.13.1 | 2026-11-07 | 🟢 GREEN | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-07.md](../results/surfaces-2026-11-07.md) |
| litellm | 1.106.6 | Windows 11 Pro 10.0.26200, Python 3.12.10 | 2026-11-02 | 🟢 GREEN | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-02.md](../results/surfaces-2026-11-02.md) |
| mcp | stdio / JSON-RPC 2.0 | Windows 11 Pro 10.0.26200, Python 3.12.10 | 2026-11-02 | 🟢 GREEN | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-02.md](../results/surfaces-2026-11-02.md) |
| opencode | 1.18.31 | Windows 11 Pro 10.0.26200, Python 3.12.10 | 2026-11-02 | ⚪ SKIP [15] | the client never reached the serve (0 completions) — an environment problem on this machine, not evidence about the surface | [surfaces-2026-11-02.md](../results/surfaces-2026-11-02.md) |
| claude-code | 2.1.310 (Claude Code) | Windows 11 Pro 10.0.26200, Python 3.12.10 | 2026-11-02 | 🔴 RED [16] | 0 call(s), 0 result(s), sources [] | [surfaces-2026-11-02.md](../results/surfaces-2026-11-02.md) |
| otel | pydantic-ai 2.64.0, otlp-http 1.45.2 | Windows 11 Pro 10.0.26200, Python 3.12.10 | 2026-11-02 | 🟢 GREEN | 1 call(s), 1 result(s), sources [1] | [surfaces-2026-11-02.md](../results/surfaces-2026-11-02.md) |

Notes on rows above, from the run's own notes file:

1. GREEN again on this machine after two SKIPs: the Application Control policy that refused litellm's native extension on 2026-11-22 and 2026-11-30 no longer does, and the one thing that changed is the operating system — 10.0.26300 here against 10.0.26200 then. Same litellm 1.110.2, now importing. LiteLLM is therefore checked on Windows at this state. Source: results/surfaces-2026-12-06-notes.md
2. the reason this run was made: no platform had checked OpenCode after the events route changed and under the repaired FastAPI / opentelemetry-api pair. GREEN on 1.19.6. Source: results/surfaces-2026-12-06-notes.md
3. the known Windows limitation, unchanged: the client cannot be pointed at a temporary home without failing to start a turn, so the probe cannot isolate it. Its verdict at this state is the GREEN on Linux in surfaces-2026-12-05.md. Source: results/surfaces-2026-12-06-notes.md
4. the detail in the report is wrong, the SKIP is right: litellm 1.110.2 is installed but will not import, because its native extension is blocked by this machine's Application Control policy (Smart App Control on, code-integrity enforcement active) — the same condition as on 2026-11-22. probe_litellm collapses absent and unimportable into one message and leaves the version empty. A condition of the machine, not of the surface; LiteLLM is unchecked on Windows at this state. Source: results/surfaces-2026-11-30-notes.md
5. the reason this run was made: no platform had checked OpenCode after the report-writing change, and this is that check — GREEN on 1.19.6. Source: results/surfaces-2026-11-30-notes.md
6. the known Windows limitation, unchanged: the client cannot be pointed at a temporary home without failing to start a turn, so the probe cannot isolate it. Its verdict at this state is the GREEN on Linux in surfaces-2026-11-29.md. Source: results/surfaces-2026-11-30-notes.md
7. run by the AI assistant in its own Linux sandbox VM, not on a machine of the team; repeats the Linux check at the commit the release is cut from, after the serve's start changed (#393). Source: results/surfaces-2026-11-22-2-notes.md
8. not installed in the assistant's sandbox; the verdict for 0.15 is the GREEN on Windows in surfaces-2026-11-22.md. Source: results/surfaces-2026-11-22-2-notes.md
9. the detail in the report is wrong, the SKIP is right: litellm 1.110.2 is installed but will not import, because its 52 MB litellm/rust_bridge/_native.pyd is blocked by this machine's Application Control policy (Smart App Control on, code-integrity enforcement active). probe_litellm collapses absent and unimportable into one message and leaves the version empty. A condition of the machine, not of the surface; the Windows verdict for LiteLLM is missing from this run. Source: results/surfaces-2026-11-22-notes.md
10. the known Windows limitation, unchanged: the client cannot be pointed at a temporary home without failing to start a turn, so the probe cannot isolate it. Its verdict for 0.15 is the GREEN on Linux in surfaces-2026-11-20-2.md. Source: results/surfaces-2026-11-22-notes.md
11. run by the AI assistant in its own Linux sandbox VM, not on a machine of the team; the Linux check before 0.15. Source: results/surfaces-2026-11-20-notes.md
12. checker defect, not the surface: the checker was started from inside a Claude Code session and passed that session's variables to the probe's own client, which then held every hook; no hook post reached the serve. Corrected in the same pull request, and green in surfaces-2026-11-20-2.md with the same client and commit. Source: results/surfaces-2026-11-20-notes.md
13. run by the AI assistant in its own Linux sandbox VM, not on a machine of the team; the check before 0.14.1, after the ingestion routes were refactored for the dry run. Source: results/surfaces-2026-11-13-notes.md
14. run by the AI assistant in its own Linux sandbox VM, not on a machine of the team; one probe only. Source: results/surfaces-2026-11-08-notes.md
15. checker defect, not the surface: on Windows the probe's temporary home was ignored (USERPROFILE), and the verdict demanded that every record carry source 1, which this probe cannot meet. Fixed in #332. Source: results/surfaces-2026-11-02-notes.md
16. checker defect, not the surface: on Windows the probe ran against the user's real settings, not its own. Fixed in #332, where this probe is SKIP on Windows. Source: results/surfaces-2026-11-02-notes.md

## Real traffic

A real client and a real model, on one machine, with what reached the
chain and what did not. Each record states its own limits.

| Integration | Client | Machine | Date | Palimpsests | What reached the chain | Record |
|---|---|---|---|---|---|---|
| claude-code | Claude Code 2.1.310 | Windows 11 Pro 10.0.26200 | 2026-10-26 | 0.13.0 | 11 reported pairs, ok and error; 4 of 26 hook posts refused for an empty bearer, cause not established | [traffic-0.14-r1-claude-code](../docs/specs/pala-1/independent-runs/traffic-0.14-r1-claude-code/RUN-RECORD.md) |
| codex | codex-cli 0.164.0 | Windows 11 Pro 10.0.26200 | 2026-10-26 | 0.13.0 | 13 reported pairs, all unobserved; none before the hooks were trusted | [traffic-0.14-r2-codex](../docs/specs/pala-1/independent-runs/traffic-0.14-r2-codex/RUN-RECORD.md) |
| otel | pydantic-ai-slim 2.61.0, OTLP/HTTP exporter 1.45.1 | Windows 11 Pro 10.0.26200 | 2026-10-26 | 0.13.0 | 3 pairs per run, ok and error, on a local model | [traffic-0.14-r3-opentelemetry](../docs/specs/pala-1/independent-runs/traffic-0.14-r3-opentelemetry/RUN-RECORD.md) |
| litellm | litellm 1.106.4 (with mcp 2.3.0) | Windows 11 Pro 10.0.26200 | 2026-10-26 | 0.13.0 | 10 reported pairs, all unobserved, on a local model | [traffic-0.14-r4-litellm](../docs/specs/pala-1/independent-runs/traffic-0.14-r4-litellm/RUN-RECORD.md) |
| mcp | Claude Code 2.1.310 through the stdio proxy | Windows 11 Pro 10.0.26200 | 2026-10-26 | 0.13.0 | 11 reported pairs with the real tool names; the server's isError recorded as error | [traffic-0.14-r5-mcp](../docs/specs/pala-1/independent-runs/traffic-0.14-r5-mcp/RUN-RECORD.md) |
| opencode | OpenCode 1.18.31 | Windows 11 Pro 10.0.26200 | 2026-11-02 | 0.13.1 | 6 and 6 pairs in two ten-prompt sessions, none left without a result, 3 ok in the second; without the serve key, 401 and nothing recorded | [traffic-0.14-opencode-3](../docs/specs/pala-1/independent-runs/traffic-0.14-opencode-3/RUN-RECORD.md) |
| opencode | OpenCode 1.18.31 | Windows 11 Pro 10.0.26200 | recorded 2026-09-22 | 0.11.0 (unreleased main) | 1 reported pair, a failed read, through the message.part.updated fallback | [opencode-traffic-2](../docs/specs/pala-1/independent-runs/opencode-traffic-2/RUN-RECORD.md) |
| opencode | OpenCode 1.18.25 to 1.18.31 | Windows 11 Pro 10.0.26200 | recorded 2026-09-17 | 0.11.0 (unreleased main) | no reported pair reached the chain | [opencode-traffic-1](../docs/specs/pala-1/independent-runs/opencode-traffic-1/RUN-RECORD.md) |
