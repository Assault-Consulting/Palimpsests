# After freeze

Observations made after `out/FREEZE.txt` was written. Neither the verifier nor the verdicts were
changed.

1. `_float_shortest_ok` in `verifier/verifier.py` accepts any 16-bit float, including NaN
   encodings other than 0xf97e00. RFC 8949 Section 4.2.2 leaves the choice of a single NaN
   representation to the protocol, so this is a limit of the stage-1 check rather than a
   departure from Section 4.2.1. No protected header in the 27 files contains a float.
2. For refusals at stage 7, the `note` field of `out/verdicts.jsonl` reads "receipt check
   failed" and does not name the receipt or condition. The receipt index, the condition and the
   decoded values are in `out/trace/<name>.txt`.
