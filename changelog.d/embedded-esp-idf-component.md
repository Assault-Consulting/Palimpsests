### Added

- **`embedded/pala` is an ESP-IDF component**, with a manifest for the
  ESP Component Registry (`idf_component.yml`, version 0.1.0; not
  published). `ports/esp_idf/pala_esp_partition.h` binds the raw flash
  port to an ESP-IDF partition. `examples/esp_idf_two_regions/` is a
  project that keeps a log in two partitions used in turn, prints the
  records on the serial port at every power-up, and comes with a host
  script that checks everything printed is one chain. Run in Espressif's
  QEMU for the ESP32 with ESP-IDF 5.5: thirteen power-ups ended by
  killing the emulator, ten torn frames stepped over, three moves to the
  other region, 301 records, one chain. Not run on a board.
- `embedded/pala/CMakeLists.txt`: outside ESP-IDF the same directory
  builds as a plain CMake library.

### Changed

- **`embedded/c` is now `embedded/pala`.** ESP-IDF names a component
  after its directory, and other build systems do the same with theirs;
  the directory is the package. Paths in the workflows, the tests, the
  fuzz harness and the site follow.
