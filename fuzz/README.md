# Fuzzing

## What is fuzzed, and why this target

`NativeSession.load_state` — the frame validator that stands between
arbitrary bytes and `NativeBackend.state_set`.

That boundary is the one worth attacking. For the real backend,
`state_set` is `llama_state_seq_set_data`: a parser written in C, where a
malformed blob is undefined behavior rather than a Python exception. Every
check our validator makes happens on the Python side of that line, and it
either holds for all inputs or it does not.

The 2026-07 internal audit ([`docs/security/AUDIT-2026-07.md`](../docs/security/AUDIT-2026-07.md))
is the reason this harness exists, and also the reason it is aimed here
rather than where fuzzing was first proposed. Its recommendation, quoted
in substance: fuzzing the pure-Python surfaces (`_canonical`,
`content_key`) has little to find, because there is barely a parser there;
the boundary worth fuzzing is the state parsing fed by `state_set`, or at
minimum the size/version header validation on our side before the bytes
cross into C. The header validation now exists, and this is what attacks
it.

## The invariant

For **any** input, exactly one of these must be true:

1. `load_state` raises `StateBlobError` and the backend was **never
   called** — no byte crossed into C; or
2. `load_state` returns and the backend was called **exactly once**.

Anything else is a finding:

| Observed | What it means |
|---|---|
| `IndexError`, `OverflowError`, `struct.error`, an unrelated `ValueError` | an input reached code that did not expect it |
| any exception raised **after** `state_set` was called | bytes crossed the boundary before the validator finished deciding |

The second row is the serious one, and it is why the harness asserts on the
**call count**, not merely on the exception type. "It raised" is half the
requirement.

## What this proves — and, more importantly, what it does not

**It proves** that our validator rejects what it should reject, and that
rejection always happens before the hand-off.

**It does not prove anything about llama.cpp's state parser.** Reaching
that code needs the `[native]` extra, a GGUF model, and an inference build
— none of which exist in CI. This harness says nothing about what
llama.cpp does with the bytes we *do* let through. Fuzzing that surface is
a separate exercise, with a model loaded, outside this workflow.

**It is not authentication.** A fuzzer that stumbles onto a well-formed
frame has, in effect, forged one — and the validator will accept it, which
is correct. A blob you did not produce is a trust problem, not a parsing
problem. It is solved by a MAC (HMAC-SHA256 under a keychain-derived key)
over persisted blobs, which lands together with the disk-backed KV store —
the point at which blobs first arrive from outside the process. Until
then: do not pass `load_state` a blob you did not produce. See
[`SECURITY.md`](../SECURITY.md), "Accepted risks".

## Why the harness shapes its own inputs

Purely random bytes essentially never carry the six-byte magic, so an
unbiased harness would spend its entire budget re-proving that the first
branch works. `_build_blob` therefore draws one of three shapes from the
fuzzer:

- **raw bytes** — the adversarial baseline;
- **a well-formed frame** over a fuzzer-chosen payload and position —
  exercises the `n_past` ceiling and the success path;
- **a near-miss** — every field independently fuzzed, so the version
  check, the declared-vs-actual length check, and the empty-payload check
  each see both sides.

Frame constants are read from `session.py` rather than copied here. A
rename then breaks the harness loudly, instead of quietly degrading it into
a magic-check fuzzer that never explores past the first branch.

## Running it

```bash
pip install atheris                     # Linux, CPython 3.11
pip install -e .                        # base package is enough
python fuzz/fuzz_state_blob.py -atheris_runs=100000 -max_len=512
```

A crash writes a reproducer file. Replay it:

```bash
python fuzz/fuzz_state_blob.py path/to/crash-<sha>
```

## In CI

[`.github/workflows/fuzz.yml`](../.github/workflows/fuzz.yml):

- **every push and PR** — 25 000 runs. Not exploration; a regression gate,
  so a crash once found cannot come back unnoticed.
- **nightly** — 15 minutes of real exploration.

Linux only, Python 3.11 pinned: Atheris bundles libFuzzer, ships wheels for
Linux alone, and trails CPython releases. The job sits outside the CI
matrix precisely so those constraints do not leak into it.

## The C core (`fuzz_pala_c.c`)

A second target, for the code in [`embedded/pala`](../embedded/pala): the
verifier, which takes headers from storage that anyone may have written,
and the encoder.

| Driven with | Held to |
|---|---|
| arbitrary bytes cut into headers of arbitrary lengths, with and without an anchor and a starting hash, each header in an allocation of exactly its size | no read outside the bytes given (the sanitizers report it) |
| a header built from the input, with up to eight TLVs | the length written is the length promised; `pala_record_extent` finds the same length; the verifier does not call the header malformed; a buffer one byte too small is refused and left untouched |

| a tool event body built into a buffer of a size the input chooses; a record key of a length the input chooses; a Merkle tree over pieces of the input | an accepted body fits its buffer and parses as TLVs to its last byte; only a 32-byte record key is accepted; the tree never refuses a leaf it has room for |

The verifier's *verdict* is not asserted here. That is the job of
`tests/test_embedded_c.py`, which compares it with the Python verifier.

```bash
clang -g -O1 -fsanitize=fuzzer,address,undefined -Iembedded/pala/include \
    fuzz/fuzz_pala_c.c embedded/pala/src/pala_core.c \
    embedded/pala/src/pala_profile.c -o fuzz_pala_c
python fuzz/make_pala_c_corpus.py corpus     # seeds, from the frozen vectors
./fuzz_pala_c corpus -runs=200000 -max_len=4096
```

Without a fuzzer runtime, `-DPALA_FUZZ_STANDALONE` builds the same harness
with a `main` that runs generated inputs:

```bash
gcc -g -O1 -fsanitize=address,undefined -DPALA_FUZZ_STANDALONE \
    -Iembedded/pala/include fuzz/fuzz_pala_c.c embedded/pala/src/pala_core.c \
    embedded/pala/src/pala_profile.c -o fuzz_pala_c
./fuzz_pala_c 300000 corpus/*
```

In CI the job `pala-c` of the same workflow builds it with the runner's
clang: 200 000 runs on every push and pull request, 15 minutes nightly.
