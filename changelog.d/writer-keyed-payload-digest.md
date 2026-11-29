### Changed

- **`palimpsests serve` writes keyed payload digests by default
  (inference profile r10, §12).** The digest of a tool's arguments and of
  its result is no longer the unkeyed SHA-256 (`EVT_PAYLOAD_DIGEST`) but
  `EVT_PAYLOAD_KEYED` with `EVT_PAYLOAD_KEY_ID`: an HMAC under a key
  derived for the one record from a segment key kept outside the chain.
  Whoever holds a chain and not its keys can no longer confirm a guessed
  value, and equal values give unrelated digests. Every reporting route —
  events, the agent hooks, traces, the wire — is affected alike; reports
  and replies do not change. **A reader from before 0.16 skips the new
  tags and shows these events without a payload digest.**
  `PALIMPSESTS_AUDIT_PAYLOAD_DIGEST=plain` keeps the unkeyed form.
- **The writer names r10** in `WRITER_OPEN` (`…; inference r10`), and the
  packaged inference vectors are at r10: 37 records, the 32 of r9
  byte-identical, with a keyed call and result at `seq` 34 and 35.

### Added

- **Payload keys.** One key per chain segment, a file of its own in
  `payload-keys` under the configuration directory
  (`PALIMPSESTS_AUDIT_PAYLOAD_KEYS` names another; the serve does not
  start if it is the chain's own directory). A cut takes a new key; a
  restart on a segment uses that segment's key; a key that is gone is
  replaced under a new `key_id` and no `KEY_SHRED` is written for it.
  `palimpsests pala bundle` never includes a key.
- **`PalaWriter(path, payload_keys=PayloadKeyStore(dir))`**, the property
  `payload_digest_mode` and `payload_key_id()`. Without a store the class
  writes the unkeyed form, byte for byte as before.
  `palimpsests.audit.payload_keys` has `record_key`, `keyed_digest` and
  `check_disclosure` (standard library only).
- **The serve says which form it writes**: a line at start, `payload_digest`
  in `GET /v1/pala/status`, `payload_digest_form` in a dry run's
  `would_record`, and four `palimpsests doctor` findings
  (`payload_digest_keyed`, `payload_digest_plain`, `payload_key_missing`,
  `payload_key_readable_by_others`).
