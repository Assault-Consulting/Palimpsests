### Documentation

- **`CLARIFICATIONS.md` C-10: a `seq` written twice, and the body nonce.**
  A `seq` can be written a second time — records lost before they
  reached the disk, a chain restored from a backup and continued, a torn
  tail — so a writer that encrypts bodies under the same key at that
  `seq` repeats an AES-GCM nonce over bytes that may survive outside the
  chain. The entry states the rule (a key that encrypts bodies does not
  outlive the writer's run: a new `key_id` at every resume) and that the
  reference writer, whose bodies are cleartext, is not affected. No
  byte, vector or verifier answer changes; `seal_body`'s docstring
  points to the entry, and inference profile §12.1 (r10) gives the same
  three cases as the reason `boot_id` is in the payload-key `info`.
