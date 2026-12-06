<!-- SPDX-FileCopyrightText: Assault Consulting -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Surface check 2026-12-06 — notes

Companion to `surfaces-2026-12-06.md`, which is the checker's own output and
is reproduced there unedited. Machine: workstation, Windows 11 10.0.26300,
Python 3.12.10, palimpsests 0.16.0 (git `569b7ed`), run from `main` after the
`events` route changed and under the repaired dependency pair. Exit code 0,
no 🔴 and no 🟠.

**Four of the five probes are 🟢 GREEN** — the most this machine has managed.
OpenCode 1.19.6 is among them, and it had not been checked at this state on
any platform.

## The dependency pair this run was made under

```
fastapi                                0.165.2
opentelemetry-api                      1.46.1
opentelemetry-sdk                      1.46.1
opentelemetry-exporter-otlp-proto-http 1.46.1
starlette                              1.10.0
pydantic-ai-slim                       2.79.0
```

Neither of the two releases that did not work together is installed:
`opentelemetry-api` is 1.46.1, not 1.46.0, and FastAPI is past 0.165.2.

Getting there took more than the checklist's command. `pip install -U -e
".[serve]"` left FastAPI at 0.165.0 and `opentelemetry-api` at 1.45.2
untouched — pip's default upgrade strategy is `only-if-needed`, so a
dependency that already satisfies the constraint is not raised. The two had
to be named: `pip install -U fastapi opentelemetry-api`. That then left the
environment inconsistent — `pip check` reported `opentelemetry-sdk 1.45.2 has
requirement opentelemetry-api==1.45.2, but you have opentelemetry-api 1.46.1`
— so the SDK and the OTLP exporter were raised with it. After that `pip
check` reports no broken requirements, and the otel probe is 🟢 GREEN.

## litellm is 🟢 GREEN again, and the standing caveat is gone

On 2026-11-22 and 2026-11-30 the LiteLLM probe was ⚪ SKIP on this machine
because an Application Control policy refused `litellm/rust_bridge/_native.pyd`
and the package would not import. **That block is gone.** The one thing that
changed is the operating system: this run reports Windows 11 **10.0.26300**,
where both earlier runs reported 10.0.26200. The same litellm 1.110.2 now
imports and the probe reports `1 call(s), 1 result(s), sources [1]`.

So LiteLLM is now checked on Windows, not only on Linux. The earlier reports
and their notes stay as written — they were true of the machine as it was.

The reporting defect recorded on 2026-11-22 is untouched and still worth
fixing: `probe_litellm` answers `litellm not installed` for an installed
package that will not import (`scripts/check_surfaces.py:290-297`). It simply
does not fire today.

## claude-code ⚪ SKIP — expected by construction

`not isolable on Windows yet — the client cannot be pointed at a temporary
home without failing to start a turn`. The known Windows limitation,
unchanged since 2026-11-02; the client's verdict at this state is the 🟢
GREEN on Linux in `surfaces-2026-12-05.md`.

## Still true on this machine, and still about no surface

The generated console scripts remain blocked:

```
Program 'palimpsests.exe' failed to run: An Application Control policy has
blocked this file
```

The package imports and runs normally through the interpreter; it is the
`.exe` launcher that is refused, and `python -m palimpsests` is not an
alternative because the package has no `__main__.py`. No probe invokes the
CLI by name, so this run is unaffected — but a checklist step that calls
`palimpsests ...` as a command has to be run through the entry point instead.
