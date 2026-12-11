### Added

- `embedded/pala/log`: a machine's log for the one who writes the
  control program. `pala_log_start` with two flash regions and what the
  device is; then one call each for a safety-related decision, a changed
  setting, an intervention and a note, with named, typed fields. It
  records at every power-up what software and settings it finds and
  that they changed. A full store makes room in the older region and
  records which records went and how many ever did, carries the records
  of changed software, changed settings and interventions over whole,
  and bounds the share notes may fill; `PALA_LOG_STOP` erases nothing
  unconfirmed and stops recording instead. `pala_log_export` gives the
  records from a `seq`, `pala_log_ack` takes a receiver's confirmation.
  Run on the flash simulator only, through power cuts during program
  operations and erases; not run on a board, and nothing but the tests
  reads its record kinds yet.
- `docs/specs/pala-1/profiles/machine.md`: draft r1 of a third profile,
  for a machine's controller. Open content, named fields, kinds for
  software state and change, configuration change, intervention, export
  confirmation, note, erasure and carried copy, and a decision as a
  `SAFETY` record. A draft: not frozen. Its numbers are listed in
  `REGISTRIES.md`.

### Fixed

- `embedded/pala/ports/pala_flash`: a region whose erase was cut short by
  a power loss begins blank and still holds old data further on.
  `pala_flash_continue` now refuses such a region (`PALA_E_RULE`) and
  `pala_flash_probe` reports it (`clean`), so that it is erased before
  it is written to; the two-regions example does so.
