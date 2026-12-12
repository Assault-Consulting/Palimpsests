### Added

- `palimpsests machine pull --store DIR (--port PORT | --exec COMMAND)`:
  a receiver for a machine's log. One visit asks the device for the
  records after the last one the store holds, checks the transfer and
  the records, writes them to the store as one more piece, and then
  confirms to the device the last record kept. The record the store
  holds last is asked for again and compared, and a device that gives
  another one is refused. `--port` needs the `pyserial` package, which
  is not a dependency. `palimpsests machine report` now takes a store
  directory. A draft, as the machine profile is.
- `embedded/pala/log/pala_link`: the device side, lines of text that
  share a serial port with a console: `PALA STATUS`, `PALA EXPORT`,
  `PALA ACK`.
- `embedded/pala/examples/esp_idf_machine_log`: an ESP-IDF project with
  the machine's log in two partitions and the link on the console port.
  Run in the emulator only.
- `pala_log_config.image_digest`: the digest of the running image where
  the platform already has it.

### Changed

- `embedded/pala/log`: when a region goes that holds both records a
  receiver confirmed and records it did not, the record of the erasure
  and the running total now cover only those not confirmed. Before, the
  whole region was counted.
