### Added

- **Reading a payload digest back.** `decode_payload_digest(record)` and
  `PayloadDigestView` in `palimpsests.audit.reader`: for a TOOL_CALL or
  TOOL_RESULT, the form (`plain`, `keyed`, `none`), the 32 bytes, the
  `key_id` of a keyed one, and `problem` where a body breaks profile
  §12.2. `pala export` lines of tool events carry the same as
  `payload_digest`. Provisional until 1.0.
- **`palimpsests pala payload-key <chain> --seq N`** prints, for the
  owner, the key of that one record; the segment key is never printed.
  **`palimpsests pala payload-check <chain> --seq N --value FILE
  [--record-key HEX]`** checks a value against a record: exit `0` match,
  `1` mismatch, `3` undecided (no digest, no key, a destroyed key, a key
  that is not 32 bytes, a value with no canonical form). An unkeyed
  digest needs no key. `--raw` digests the file's bytes as they are.
- **`palimpsests pala payload-shred --key-id N`** destroys a segment's
  payload key and notes it on the chain. The key file is destroyed first
  and checked to be gone; `KEY_SHRED` is written after. A destruction
  stopped in between is noted at the next start of the serve or of the
  command. A destroyed key's `key_id` is never given to another key. The
  serve must be stopped while the command runs.

### Changed

- **A `KEY_SHRED` that names targets** raises no `shred_target_key_mismatch`
  for a target whose keyed payload digest was taken under the destroyed
  key (profile §12.4); for a body key the rule is unchanged.
