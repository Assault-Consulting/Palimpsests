### Documentation

- **`CLARIFICATIONS.md` C-10: a torn record's `seq` and the body nonce.**
  The `seq` of a record removed with a torn tail is written again after
  resume, so a writer that encrypts bodies under the same key at that
  `seq` repeats an AES-GCM nonce over bytes that may survive outside the
  chain. The entry states the rule (a new `key_id` for encrypted bodies
  after a resume that removed a torn tail) and that the reference
  writer, whose bodies are cleartext, is not affected. No byte, vector
  or verifier answer changes; `seal_body`'s docstring points to the
  entry.
