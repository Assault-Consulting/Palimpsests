# Verifier contract for this reading

This is the command-line contract under which the reading's verifier will be scored
afterwards. It restates the external-verifier contract of the corpus harness in
agent-evidence-vectors 0.39.0 (`run_vectors.py`, module docstring, "External-implementation
contract"), narrowed to what this corpus uses. It contains no expected answer.

## Invocation

```
<cmd> <vector-file>
```

One vector file per invocation. A vector file is one of the JSON files in `statements/`
(format: `profile/vector-file-format.md`).

## Answer

- Exit status 0 means valid; any non-zero exit status means invalid.
- The LAST line of stdout is one JSON object on one line:

```
{"verdict": "valid", "codes": []}
{"verdict": "invalid", "codes": ["<code>", ...]}
```

- `codes` is compared as a set; order and message text carry nothing. For an invalid
  answer it names the condition or conditions that made the statement fail, using the
  spellings in `codes.json`. A verifier may name more than one code when more than one
  condition holds.
- Nothing else on the last line. Diagnostics may go to stderr or to earlier stdout lines.

## Code vocabulary

`codes.json` lists the code spellings the scorer recognises, sorted alphabetically. The
list is the vocabulary only: it says nothing about which statement, if any, carries which
condition, and a code in the list need not apply to any of the 27 statements. If the
reading finds a failing condition that no code in the list names, answer invalid with a
code of the reading's own (lowercase, hyphenated) and record it in the ambiguity log.

## Where the documents do not decide

Section 9 of the profile says that some members sit where the profile and the documents
it cites do not choose between readings. Where the reading meets such a point, it takes
one reading, applies that reading to every statement it touches, and records it in the
ambiguity log with the text that leaves the point open.
