### Added

- **Recovery and a file storage port in the C core (`embedded/pala/`).**
  `pala_recover` walks what storage holds after a restart and gives the
  values a chain is continued from. A record the power cut short is cut
  away; a complete record whose body no longer matches its digest is
  kept and reported; bytes that are not a record are never cut.
  `ports/pala_stdio.c` keeps a log in one file through the C file
  interface with `fsync` and `ftruncate`: it begins or continues the
  chain, returns from a write when the record is on stable storage, and
  refuses a log that does not verify, leaving it as found. Tested by
  cutting a log at every byte of its last record. Run on Linux only: on
  no microcontroller yet.
