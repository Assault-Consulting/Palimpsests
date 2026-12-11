### Added

- **`embedded/pala/`: the PALA-1 core in C99 for small machines.** The
  header codec, the record hash and a writer, with no heap and nothing
  from the platform but `memcpy` and `memset`; storage is a function the
  integrator supplies. A chain written with it is read by the same
  `pala verify` and `pala export` as any other. Every header in the
  frozen `test-vectors.json` is reproduced byte for byte, and a chain
  with a restart in the middle satisfies the Python verifier; a new CI
  job runs this with gcc and clang and under sanitizers. It writes
  only: no verifier, profile helpers, encryption or storage port yet,
  and it has not been run on a device. Not part of the Python package.
