<!-- SPDX-FileCopyrightText: Assault Consulting -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Surface check 2026-11-30 — notes on the two SKIPs

Companion to `surfaces-2026-11-30.md`, which is the checker's own output and
is reproduced there unedited. Machine: workstation, Windows 11 10.0.26200,
Python 3.12.10, palimpsests 0.15.0 (git `e7ac86f`), run from `main` after the
report-writing change. Exit code 0, no 🔴 and no 🟠.

The point of this run was OpenCode, which no platform had checked at this
state: **🟢 GREEN on 1.19.6**, `1 call(s), 1 result(s), sources [0, 1]`.

## litellm ⚪ SKIP — the same machine policy as on 2026-11-22

The report says `litellm not installed`. litellm 1.110.2 is installed and
will not import: its native extension is blocked here.

```
ImportError: DLL load failed while importing _native: An Application Control
policy has blocked this file.
```

Smart App Control is on and code-integrity enforcement is active on this
workstation, so an unattested native binary does not load. A condition of
the machine, not of the LiteLLM surface — on Linux the same litellm is 🟢
GREEN in `surfaces-2026-11-29.md`. LiteLLM is therefore **unchecked on
Windows** in this run, as it was on 2026-11-22.

The checker's share remains the reporting defect recorded on 2026-11-22:
`probe_litellm` wraps the import and the metadata lookup in one
`try` / `except Exception` and answers `litellm not installed`
(`scripts/check_surfaces.py:290-297`), so "absent" and "present but
unimportable" produce the same sentence and the Version column is left empty
although `importlib.metadata.version("litellm")` would return `1.110.2`. Not
changed here: the checker is not touched in a report pull request.

## claude-code ⚪ SKIP — expected by construction

`not isolable on Windows yet — the client cannot be pointed at a temporary
home without failing to start a turn`. The known Windows limitation,
unchanged since 2026-11-02; the client's verdict at this state is the 🟢
GREEN on Linux in `surfaces-2026-11-29.md`.

## One thing that is new on this machine, and is not about any surface

The same Application Control policy now also blocks the **console script**
that `pip install -e .` generates:

```
Program 'palimpsests.exe' failed to run: An Application Control policy has
blocked this file
```

The package imports and runs normally through the interpreter; it is the
generated `.exe` launcher that is refused, and `python -m palimpsests` is not
an alternative because the package has no `__main__.py`. The probes in this
run are unaffected — none of them invokes the CLI by name — but any step of a
checklist that calls `palimpsests ...` as a command cannot be carried out on
this workstation.
