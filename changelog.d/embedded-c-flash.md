### Added

- **A storage port for NOR flash with no file system
  (`embedded/pala/ports/pala_flash.c`).** For a microcontroller's own flash
  or a serial flash chip: the integrator supplies a read and a program
  function and the size of the program unit. The port keeps the rules of
  the strictest flash — whole units at aligned addresses, each
  programmed once, no erase — so that one port serves every kind. A
  record sits in a frame sealed last; a frame a loss of power left
  unfinished is stepped over, an unreadable unit likewise; the log
  leaves the device as an ordinary container. Tested on a simulator that
  enforces those rules, with the power cut during every program unit at
  four unit sizes. On no chip yet, and with no driver for any.
