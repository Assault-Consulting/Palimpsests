### Added

- **`embedded/pala` is a Zephyr module** (`CONFIG_PALA`), and the
  repository is one for a west manifest that lists it as a project.
  `ports/zephyr/pala_zephyr_flash.h` binds the raw flash port to a flash
  area of the flash map; the program unit is the area's write
  alignment. `examples/zephyr_two_regions/` is the two-regions example
  as a Zephyr application. Run with Zephyr 4.5.0 on the native simulator
  and its simulated flash: 82 starts ended by killing the program, more
  than 84 000 records and 977 moves between the regions, each run one
  chain with nothing missing. None of the kills fell in the middle of a
  write. Not run on a board.
