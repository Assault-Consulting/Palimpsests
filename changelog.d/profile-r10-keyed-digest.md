### Added

- **Inference profile r10: a keyed payload digest (specification and
  vectors).** Tags 0x001B `EVT_PAYLOAD_KEYED` and 0x001C
  `EVT_PAYLOAD_KEY_ID`, profile §12: HMAC-SHA-256 over the §11 digest of
  a tool's arguments or result, under a key derived for the one record
  from a segment key kept outside the log. A guessed value cannot be
  confirmed from the chain, equal values give unrelated digests, and one
  record can be proved by handing over its value and its record key.
  `EVT_PAYLOAD_DIGEST` keeps its value and meaning. New vectors,
  `payload-keyed-digest-vectors.json`, generated with the standard
  library only and gated in CI; `payload-digest-vectors.json` and every
  record of `inference-vectors.json` are byte-identical. **r10 is now the
  revision named for 1.0** (§9.1). The writer of this release still emits
  r9; nothing it writes or reads changes here.
