### Added

- **A chain verifier in the C core (`embedded/pala/`).** Section 7.1 one
  header at a time, with no key, no body and a state of under 130 bytes
  whatever the length of the chain; with a head kept outside the log,
  the three answers of section 7.2 (complete, an unanchored tail of N
  records, replaced or truncated); a later segment from the hash it must
  link to; and a walk over a container by the frozen fields alone. It is
  compared with the Python verifier on the frozen chain, on each
  demonstration the vectors describe and on six hundred chains damaged
  at random, and the same tests run under sanitizers. It gives the
  verdict only: no advisory notes, no body checks, no Merkle proofs or
  witness receipts. Not run on a device.
