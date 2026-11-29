### Changed

- **The documents say what a payload digest still tells.** `docs/RETENTION.md`
  no longer says the log keeps personal data out "by construction": the
  payload digest of a tool's arguments or result is an unkeyed SHA-256, so
  a guessed value can be confirmed by anyone holding the chain, equal
  content gives equal digests in every chain, and `KEY_SHRED` does not
  remove a digest. The threat model names both risks as unmitigated in the
  format today. `CLARIFICATIONS.md` C-9 (non-normative) states that a
  `KEY_SHRED` record is a declaration and that erasure requires the
  destruction of every copy of the key. No code and no verifier answer
  changes.
