### Fixed

- **A result reported to `POST /v1/pala/events` with a `content` that is
  not a string is digested in its canonical form.** It was digested as
  the Python text of the value (`{'status': 'sent'}`), which nothing
  outside this implementation could reproduce, so `pala payload-check`
  answered MISMATCH for such a result. It is now the RFC 8785 canonical
  JSON of the value, as `arguments` have always been; a value with no
  canonical form is recorded without a digest. **A string `content` is
  unchanged** — its UTF-8 bytes — and that is what every integration
  shipped here sends. Digests of non-string content written by 0.16.0
  and earlier stay as they were written.

### Added

- **`pala export` names the tool and the reference.** The line of a
  `TOOL_CALL` carries `tool_name`; the line of a record that answers
  another — a `TOOL_RESULT`, an acknowledgement — carries `ref_seq` and
  `ref_hash`. Both were readable only as hex in `body_tlvs`.
