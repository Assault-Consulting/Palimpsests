### Added

- **A profile layer in the C core (`embedded/pala/`).** A builder for record
  bodies; the bodies of a tool call and its result as the inference
  profile lays them out; the keyed payload digest of profile section 12
  with the derivation of a record key and the check of a disclosure; and
  the Merkle tree hash of core section 4.3, one leaf at a time. Held to
  the published vectors: every record key and all 54 keyed digests, the
  eight disclosures, the body of each of the ten tool events of the
  inference vectors, and the reference Merkle root for every small tree.
  A chain written as a controller would write it is read by the Python
  reader, which confirms a disclosure of each record. No canonical JSON,
  no key storage and no Merkle proofs on the device; not run on one.
