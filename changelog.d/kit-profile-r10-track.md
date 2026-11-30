### Documentation

- **The verification kit has a track for the inference profile at r10.**
  `verification-kit/PROFILE-R10.md` registers the task before any run:
  seven input files at the tag `v0.16.0` with their SHA-256, a pass bar
  of eleven items — the eight of r9 on a chain of 37 records, and three
  for the keyed payload digest of profile §12 (the keyed digest vectors,
  the two keyed records of the chain recomputed from their own headers,
  the disclosures) — and seven constructed cases as a SHOULD.
  `fetch-inputs.sh profile-r10` builds the sealed package;
  `RUN-RECORD-PROFILE-R10-TEMPLATE.md` is its record. A new run reads
  r10; the r9 track stays as registered. A test now holds every file of
  r10 to its digest at the tag: from 0.16 r10 is not edited in place.
