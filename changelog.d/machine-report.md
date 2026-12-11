### Added

- `palimpsests machine report PIECE...`: reads a machine's log, the
  records of the machine profile as `embedded/pala/log` writes them.
  Joins the pieces a receiver took from a device by `seq`, checks them
  by the core's rules, and reports which software ran over which
  records, changes of software and settings, interventions, decisions
  of safety functions with their named fields, records the device could
  not take, a receiver's confirmations, and what the device erased
  against its own count. Records that were erased and carried over are
  read from their copies. The profile's advisories are reported apart
  from the verdict on the chain. Text, or `--json`
  (`pala-machine-report/draft-1`). A draft, as the profile is: not part
  of the consumer surface, and it may change in any release.
- `palimpsests.audit.profiles.machine`: the profile's numbers, and its
  bodies and named values encoded and decoded.

### Changed

- `docs/specs/pala-1/profiles/machine.md` (draft r1): the reader's rules
  in section 5 are stated as the reader applies them. A
  `SOFTWARE_CHANGED` follows the state it is about; a `CONFIG_CHANGED`
  accounts for a difference as an `INTERVENTION` does; the kinds that
  may not precede a `SOFTWARE_STATE` are 201 to 203, 205 and 300;
  absent records are held against the last running total.
