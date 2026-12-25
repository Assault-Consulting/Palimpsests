# Changelog

All notable changes to Palimpsests are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
once it reaches v1.0. Before v1.0, minor versions may include breaking
API changes.

## [Unreleased]

## [0.17.0] — 2026-12-25

PALA-1 on a microcontroller and beside a robot. The format core, the
inference profile (r10), the test vectors and the verification report are
unchanged.

New in this release: an embedded C SDK under `embedded/pala` (a core and a
verifier with no heap, a flash log that survives power loss, packaging for
ESP-IDF, Zephyr and STM32); a machine's log for a control program, with a
draft profile, a reader (`palimpsests machine report`) and a receiver
(`palimpsests machine pull`); and four ROS 2 integrations that record action
goals, a node's parameters and the digest of a bag. **The embedded code was
run on a flash simulator and in an ESP32 emulator, not on a board. The
machine profile is a draft and is not part of the consumer surface.**

Three changes to act on:

- **A call a client reported is no longer closed as `cancelled` when the
  serve stops.** A chain written from this version on holds fewer
  `TOOL_RESULT` records with that outcome; a reader names such a call in the
  advisory note `tool_call_unanswered`. A consumer that counted on every
  call having a result reads the note instead.
- **Payload key files are read only if they are the owner's alone.** If key
  files were ever copied with wider modes, run `chmod 600` on them before
  upgrading; otherwise the serve warns, leaves the file and makes a new key
  under a new id for that segment.
- **Native engine (level 3) only:** text is now read as text. The written
  form of a model's control token in a user's message or a tool's result is
  no longer read as that token. Levels 1 and 2 were not affected.

Surface checks for this release: `results/surfaces-2026-12-25.md` (Linux:
LiteLLM, the MCP proxy, OpenCode, Claude Code and OTLP, on FastAPI 0.168.4
and `opentelemetry-api` 1.46.2) and `results/surfaces-2026-12-25-2.md`
(Windows: LiteLLM, the MCP proxy, OpenCode and OTLP, on FastAPI 0.168.5 and
`opentelemetry-api` 1.46.2). **Claude Code was not checked on Windows: the
probe cannot isolate that client there. Nothing was checked on macOS.** No
probe exists for Codex.

### Security

- **The C core is analysed and fuzzed.** CodeQL now covers C beside
  Python and the workflows, from a build of `embedded/pala` it watches. A
  libFuzzer harness, `fuzz/fuzz_pala_c.c`, drives the C verifier with
  arbitrary bytes cut into headers and holds the encoder to four
  properties, under the address and undefined-behaviour sanitizers:
  200 000 runs on every change, fifteen minutes nightly. Its seeds are
  derived from the frozen vectors at run time.

- Native engine (level 3): text is read as text. `LlamaCppBackend.tokenize`
  passed `parse_special=True` to llama.cpp for everything, so the written
  form of a control token (`<|im_end|>`, `<|start_header_id|>`) in a
  user's message or a tool's result became that token: a tool's result
  could end the turn and open a role of its own. The default is now
  `parse_special=False`, and the text is also cut inside the written form
  of every control token and every token the model's maker added to the
  vocabulary, because llama.cpp reads the latter from their written forms
  whatever it is told (290 of 290 on the Qwen2 vocabulary, measured).
  Checked on the vocabularies llama.cpp ships for Llama 3 BPE, Llama SPM,
  Phi-3 and Qwen2 with llama-cpp-python 0.3.38: no written form is read
  as its token; text without such forms tokenizes as before.
  `parse_special=True` remains for a template composed by code.
  Still open, and named in `docs/THREAT_MODEL.md`: the native engine
  renders a conversation as plain `role: content` lines, so a text with a
  line `system: …` can still pose as a role. Levels 1 and 2 are not
  affected by either.
- Payload keys: a key file is read only if it is a regular file that is
  not a link, that nobody but its owner can read or write (POSIX), that
  holds exactly 32 bytes, and that is still the file that was looked at
  when it is opened. Any other file is left in place and not used, and
  the warning says why. Before, any file of 32 bytes under the name was
  used. A deployment whose key files were copied with wider modes will
  see the warning and a new key under a new id for the segment:
  `chmod 600` the files first.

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

- **The flash port goes on in another region when one is full
  (`pala_flash_continue`, `pala_flash_probe`).** The next region opens
  with the inference profile's `SEGMENT_CONTINUATION` record (section
  3.2): the head before it, its ordinal, the retention declared, and the
  root of the tree over every record of the chain so far. The tree is
  carried from region to region on the device, so the root covers
  records erased long before. With two regions used in turn the log has
  no end. The port still never erases: reading a full region out and
  erasing it are the integrator's. Tested on the simulator with the
  power cut during every program unit of a move, and by a model of a
  device's life in the fuzz harness. On no chip yet.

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

- **A chain verifier in the C core (`embedded/pala/`).** Section 7.1 one
  header at a time, with no key, no body and a state of under 130 bytes
  whatever the length of the chain; with a head kept outside the log,
  the three answers of section 7.2 (complete, an unanchored tail of N
  records, replaced or truncated); a later segment from the hash it must
  link to; and a walk over a container by the frozen fields alone. It is
  compared with the Python verifier on the frozen chain, on each
  demonstration the vectors describe and on six hundred chains damaged
  at random, and the same tests run under sanitizers. It gives the
  verdict only: no advisory notes, no body checks, no Merkle proofs or
  witness receipts. Not run on a device.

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

- **`embedded/pala/ports/stm32/`: the flash port on the internal flash
  of an STM32, through ST's HAL.** One source file for every family; the
  program unit follows from the programming modes the family's HAL
  defines (1 byte on F4, 2 on F1, 8 on L4 and G0, 16 on U5, 32 on H7).
  It compiles against ST's HAL for F1, F4, G0, H7, L4 and U5
  (`tools/check_stm32_hal.sh`) and **has not been run on a board**; its
  README says what is left to the integrator, above all reading a word
  that a power loss left half programmed on a family with ECC.
- `examples/two_regions/`: the part of the two-regions example that is
  the same on every chip, with the host script that checks what a board
  printed. The ESP-IDF example is now a thin project around it, and
  `examples/stm32_two_regions/` is its counterpart for an STM32CubeMX
  project (compiled, not run). The shared part runs on the flash
  simulator in the tests, through series of thirty power cuts.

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

- `LlamaCppBackend`: `n_vocab()`, `token_attr()`, `token_piece()`,
  `is_control()`, `detokenize(..., special=False)`, and the vocabulary
  layer `palimpsests.providers.native.llamacpp_vocab.LlamaVocab`, usable
  on a vocabulary-only GGUF. Provisional: not part of the consumer
  surface.
- `NativeBackendError` (a `RuntimeError`): a llama-cpp-python build that
  lacks a call the backend makes, a missing model file, a file llama.cpp
  cannot load and a context that cannot be made are each refused with
  what is wrong and what to do.

- **Advisory note `tool_call_unanswered`.** A reader now names each
  `TOOL_CALL` that no `TOOL_RESULT` in the chain answers. It is a note,
  not a verdict: the tool may have finished, and a chain still being
  written may yet receive the result. `docs/WRITER-SURFACE.md` had named
  this note since 0.15 while no reader raised it; now one does.

- **`integrations/ros2/pala_action_observer.py`: ROS 2 action goals
  recorded from beside the action server.** A node of its own that
  listens to the status topic every action server publishes and reports
  each goal it sees and how it ended, whoever sent it and without a
  change to that code. It sees a goal's id and status, not its content,
  so a record commits to the id. Checked with ROS 2 Lyrical Luth and
  turtlesim against palimpsests 0.16.1: three goals from an ordinary
  action client, and an observer started after goals had ended. Not on a
  robot.

- **`integrations/ros2/`: a ROS 2 action goal and its result as a
  `TOOL_CALL` / `TOOL_RESULT` pair.** One file beside the commanding
  node, `pala_action_reporter.py`, wraps rclpy's action client and
  reports to `POST /v1/pala/events`: the action's name, digests of the
  goal and of the result, and the goal's final status as the outcome.
  Nothing in the package or the format changed. Checked with ROS 2
  Lyrical Luth and turtlesim; not on a robot.

- **`integrations/ros2/pala_bag_digest.py`: a rosbag2 bag on the
  record.** It lists a closed bag's files with their sizes and SHA-256
  digests and reports the list through `POST /v1/pala/events`, so the
  chain commits to it beside the goals the bag covers. `check` compares
  the bag with the list afterwards and `list` prints it for
  `pala payload-check`. Standard library only. Run with `ros2 bag
  record` on ROS 2 Lyrical: one bit flipped in the bag showed against
  both the list and the chain. Whole files from the moment of sealing;
  not messages, and not the time before.
- Site: a runbook page, "Show that a rosbag was not changed after it was
  recorded", with that run.

- **`integrations/ros2/pala_param_observer.py`: a ROS 2 node's
  parameters and every change to them, on the record.** A node of its
  own: it reads the parameters of the nodes it is given when it starts,
  then reports each message about them on `/parameter_events` through
  `POST /v1/pala/events`, with the node's own time of the change. The
  chain commits to the values and holds none; `--keep DIR` writes what
  was reported, for `pala payload-check`. A report that cannot be made
  is kept and retried in order. Run with turtlesim on ROS 2 Lyrical,
  including with the server stopped while parameters changed. It does
  not know who made a change.
- Site: a runbook page, "Record every change to a ROS 2 node's
  parameters", with those runs.

- Site: a new page, `/what-an-inspector-can-verify/` — what someone who
  is handed a robot's log and nothing else can establish: from the file
  alone, with the last fingerprint kept elsewhere, with one record
  disclosed by the owner, and what no log shows. The commands and their
  output are from a run with palimpsests 0.16.1.

- Site: a new page, `/robot-audit-trail/` — what a bag does not answer,
  what goes on the record, three places to keep the log (the code that
  sends goals, a watcher beside the action server, the controller
  itself), working without a network, what was run with ROS 2 and Nav2
  in simulation and what was not, and what Annex III of Regulation (EU)
  2023/1230 asks a machine to record, from the text of the Regulation.
  Linked from the home page, the integrations page, the two ROS 2
  runbook pages and the note on robots.

### Changed

- **The flash port keeps room for two `BOOT` records in every region
  (`PALA_FLASH_BOOT_RESERVE`)** that ordinary records may not use, so a
  device that powers up with a full region can say so in the chain
  before it moves on. `pala_flash_write` reports a full region that much
  earlier, and `pala_flash_free` counts without it. The port's code is
  about 4.7 KiB on Cortex-M0 (was 2.1) and its state about 1.9 KiB (was
  0.8).

- **`embedded/c` is now `embedded/pala`.** ESP-IDF names a component
  after its directory, and other build systems do the same with theirs;
  the directory is the package. Paths in the workflows, the tests, the
  fuzz harness and the site follow.

- `embedded/pala/log`: when a region goes that holds both records a
  receiver confirmed and records it did not, the record of the erasure
  and the running total now cover only those not confirmed. Before, the
  whole region was counted.

- `docs/specs/pala-1/profiles/machine.md` (draft r1): the reader's rules
  in section 5 are stated as the reader applies them. A
  `SOFTWARE_CHANGED` follows the state it is about; a `CONFIG_CHANGED`
  accounts for a difference as an `INTERVENTION` does; the kinds that
  may not precede a `SOFTWARE_STATE` are 201 to 203, 205 and 300;
  absent records are held against the last running total.

- What llama.cpp prints while loading a model goes to the
  `palimpsests.native.llama` logger (warnings and errors at their own
  level, the rest at DEBUG) instead of the process's standard streams.
- The directory check for `PALIMPSESTS_PAYLOAD_KEYS` folds `..` by name
  when a path cannot be resolved, so `chain/x/../` is still recognised
  as the chain's directory.
- `docs/USAGE.md`: without an anchor the last record of a chain can be
  changed, not only cut; stated with what was measured on the demo chain.
- CI, clean-room job: a bit changed early in the demo chain must be a
  VIOLATION, and a bit changed in its last record must be a VIOLATION
  against the head taken before the change.

- **A call a client reported is no longer closed as `cancelled` when the
  serve stops.** A call parsed from the wire belongs to a conversation
  the serve carried, and is closed as `cancelled` at the stop, as before.
  A call reported through `POST /v1/pala/events`, a hook route or OTLP
  runs in another process, and the serve stopping says nothing about it:
  the tool may be running still. No result is written for such a call;
  it stays in the chain as a call with no result, and the serve logs how
  many it left. Found with a simulated robot: the program that sent a
  goal was killed, the log said `cancelled`, and the motion had
  completed. **A chain written from this version on holds fewer
  `TOOL_RESULT` records with outcome `cancelled`; a consumer that counted
  on every call having a result must read the note below instead.**

- Site: the home page has a section on robots and autonomous machines,
  with links to the page on robots and to the three ROS 2 runbook pages.
  Before, the only link was inside a paragraph on agents.

### Fixed

- `embedded/pala/ports/pala_flash`: a region whose erase was cut short by
  a power loss begins blank and still holds old data further on.
  `pala_flash_continue` now refuses such a region (`PALA_E_RULE`) and
  `pala_flash_probe` reports it (`clean`), so that it is erased before
  it is written to; the two-regions example does so.

- **A device that kept losing power on a full region could be left
  unable to open its log.** Each power-up wrote a `BOOT` into the room
  kept for it; after two, `pala_flash_open` returned `PALA_E_SPACE` and
  there was no way on. Found by running the example through a series of
  power cuts. Now the move to the other region is made straight from
  that state (`pala_flash_continue` accepts a log that
  `pala_flash_open` has just refused for lack of room): the record that
  opens the new segment is the first of that power-up, says so in its
  detail, and its `BOOT` is the second. The fuzz model no longer accepts a power-up that ends
  without an open log while the power is on.

### Documentation

- **A runbook page on Nav2**, `/runbook/nav2-navigation-audit-trail/`:
  every navigation goal a robot receives and the planning and
  path-following steps the navigator runs for it, recorded with nothing
  in Nav2 changed. With the output of a run on Nav2 1.5.2 and its
  loopback simulator against palimpsests 0.16.1: a goal reached, one
  cancelled on the way, one outside the map that failed at planning. It
  says what the log does not tie together and that no robot, sensor or
  obstacle was involved. `integrations/ros2/example_nav2.py` is the
  commander of that run.

- The runbook page on ROS 2 gains a step for the observer, with the
  output of that run, and the integration's README sets the two ways
  side by side: what each records and what each cannot see.

- **A runbook page**, `/runbook/ros2-action-audit-trail/`: a log of the
  goals sent to a ROS 2 robot, with the output of a real run on
  palimpsests 0.16.1 — a goal that completed, one that was cancelled, a
  commander killed in the middle, and a goal checked against the log
  with `pala payload-check`.
- **A note in plain words**, `/notes/robot-audit-trail-ros2/`: what a
  tamper-evident log adds to a ROS 2 robot beside its bag, what the
  turtlesim run showed, and what it does not cover.
- The home page states the OpenSSF Scorecard as read on 8 December 2026
  (9.0 of 10; it said 8.4 on 26 November).

## [0.16.1] — 2026-12-06

**A patch release: no format changes, nothing removed.** The PALA-1 core,
the inference profile (r10), the report format and every vector are those
of 0.16.0.

**It fixes the digest of a result that is not text.** A result reported to
`POST /v1/pala/events` with a `content` that is a JSON object, a list or a
number was digested as the Python text of the value, which nothing outside
this implementation could reproduce: `pala payload-check` answered MISMATCH
for a true value. It is now digested in its canonical form, as arguments
have always been. A string `content` — what every integration shipped here
sends — is unchanged. **If your own code reported non-string results to a
0.16.0 serve, the digests of those records stay as they were written and
cannot be checked with `pala payload-check`; records written after the
upgrade can.** The chain itself verifies as before.

**If a serve installed on 4 or 5 December 2026 answers every request with
500**, the cause is two releases of its dependencies that did not work
together, not this package: `pip install -U fastapi opentelemetry-api`
repairs it. The `serve` extra now excludes the one release that broke.

It also ships what was ready and purely additive: `pala export` names the
tool of a call and the record an answer refers to; the verification kit has
a track for the inference profile at r10.

Surface checks for this release: `results/surfaces-2026-12-05.md` (Linux:
LiteLLM, the MCP proxy, Claude Code and OTLP, on FastAPI 0.165.2 and
`opentelemetry-api` 1.46.1) and `results/surfaces-2026-12-06.md` (Windows:
LiteLLM, the MCP proxy, OpenCode 1.19.6 and OTLP, on the same pair).
**Claude Code was not checked on Windows; nothing was checked on macOS.**
No probe exists for Codex.

### Added

- **`pala export` names the tool and the reference.** The line of a
  `TOOL_CALL` carries `tool_name`; the line of a record that answers
  another — a `TOOL_RESULT`, an acknowledgement — carries `ref_seq` and
  `ref_hash`. Both were readable only as hex in `body_tlvs`.

### Fixed

- **A serve installed between 4 December 2026, 17:20 UTC, and the next
  day could answer every request with 500.** `opentelemetry-api` 1.46.0
  made the arguments of `get_logger()` keyword-only; FastAPI 0.165.1,
  which the `serve` extra installs and which requires
  `opentelemetry-api`, called it with positional ones. Nothing in this
  package changed: a fresh `pip install 'palimpsests[serve]'` of 0.16.0
  resolved to the two together. Both projects fixed it within a day
  (`opentelemetry-api` 1.46.1, FastAPI 0.165.2), and a fresh install
  works again. The `serve` extra now excludes `opentelemetry-api` 1.46.0
  so that the one broken release cannot be chosen. An environment that
  was installed in that window is repaired with
  `pip install -U fastapi opentelemetry-api`.

- **A result reported to `POST /v1/pala/events` with a `content` that is
  not a string is digested in its canonical form.** It was digested as
  the Python text of the value (`{'status': 'sent'}`), which nothing
  outside this implementation could reproduce, so `pala payload-check`
  answered MISMATCH for such a result. It is now the RFC 8785 canonical
  JSON of the value, as `arguments` have always been; a value with no
  canonical form is recorded without a digest. **A string `content` is
  unchanged** — its UTF-8 bytes — and that is what every integration
  shipped here sends. Digests of non-string content written by 0.16.0
  and earlier stay as they were written.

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

- **A note on log retention under the EU AI Act**
  (`/notes/eu-ai-act-log-retention/`): Articles 12, 19 and 26(6) read
  separately — what the system must be able to record, what the provider
  keeps, what the deployer keeps; six months as a floor; "under their
  control"; logs and the ten-year documents of Article 18; access under
  Article 21; the application dates as amended by Regulation (EU)
  2026/1744 and Article 111. Checked against the Commission's
  consolidated text on 4 December 2026. Not legal advice.

- **Six runbook pages**, each checked against palimpsests 0.16.0 from
  PyPI with the output shown: how to log what an AI agent did from your
  own code (`POST /v1/pala/events`, dry run first); what to log for an AI
  agent, as a checklist with one listing of a real log; proving one
  action to another person with `pala payload-key` and
  `pala payload-check`; making a log append-only with the operating
  system's own mark and keeping its head elsewhere; erasing what a log
  can prove with `pala payload-shred`; and five questions that tell
  agent observability from an audit trail. The audit-trail page and two
  existing recipes link them.

## [0.16.0] — 2026-11-30

**The PALA-1 core is unchanged (frozen at v1.0). The inference profile moves
from r9 to r10, and r10 is the revision Palimpsests 1.0 implements.** This
release changes what a chain tells about the content it does not hold. Until
now the digest of a tool's arguments and of its result was an unkeyed SHA-256:
whoever held a chain could test a guessed value against it, and equal values
gave equal digests in every chain. From 0.16 `palimpsests serve` writes the
digest **keyed** (r10, profile §12): under a key derived for the one record
from a segment key kept outside the chain. One record is proved by handing
over its value and its record key (`pala payload-key`, `pala payload-check`);
a segment's key is destroyed, and the destruction noted on the chain, with
`pala payload-shred`. The documents now say what the unkeyed digest tells,
and that a `KEY_SHRED` record is a declaration.

**What an operator must do.** The keys are in a directory beside the
configuration directory (`~/.config/palimpsests-keys`), not in it. Back it
up on its own, apart from the chain: a chain without its keys still
verifies, and its payload digests prove nothing. A serve upgraded on an
existing chain continues that chain; records written before the upgrade
keep their unkeyed digests. `PALIMPSESTS_AUDIT_PAYLOAD_DIGEST=plain` keeps
the unkeyed form.

**Breaks a consumer will meet** — each is described under Changed below:

- tool events written by `palimpsests serve` carry `EVT_PAYLOAD_KEYED` and
  `EVT_PAYLOAD_KEY_ID` in place of `EVT_PAYLOAD_DIGEST`; a reader from
  before 0.16 skips them and shows such an event without a payload digest
  (r10);
- a writer names `inference r10` in `WRITER_OPEN`;
- the inference profile's companion vectors hold four boots and 37 records;
  the 32 records of r9 are byte-identical (r10);
- `verify_statement` called with a reader and `expected_head=None` used to
  answer `head_mismatch` and now compares with the head at the statement's
  `last_seq`.

A chain written by a bare `PalaWriter`, and the unkeyed tag itself, are
unchanged. The verification report stays `pala-verification-report/2` and
gains names beside its fixed sentences.

Surface checks for this release: `results/surfaces-2026-11-29.md` (Linux:
LiteLLM, the MCP proxy, Claude Code and OTLP, with the client versions of
22 November) and `results/surfaces-2026-11-30.md` (Windows: the MCP proxy,
OpenCode 1.19.6 and OTLP). **LiteLLM and Claude Code were not checked on
Windows; nothing was checked on macOS.** No probe exists for Codex.

### Security

- **Vulnerability scanners no longer read an archived run's pins as this
  project's dependencies.** `docs/interop/dps-reading-1` and `-1b` keep
  the `requirements.txt` their readings were run with, which pins
  `cryptography` 46.0.6; five advisories published since apply to that
  version. The files are records and are not changed. An
  `osv-scanner.toml` beside each names the five advisories and why they
  do not apply: nothing in the package installs or ships those pins. The
  package's own extras require `cryptography` 50.0.2 or later, to which
  none of the five applies.

### Added

- **`verify_statement` can take the expected head from the chain.** With a
  `reader` and no `expected_head`, a SCITT statement is compared with the
  hash of the record at its own `last_seq` in that chain: "is this
  statement about this chain", for a chain that has grown since the
  statement was signed, without the caller reading the payload first. The
  range is judged before the chain is consulted; a chain with no record at
  that seq is refused as `chain_too_short`. `StatementCheck.head_seq` is
  the seq compared at, `None` when the caller supplied the head. A call
  that passes a head is unchanged. One call changes its answer: `None` as
  the head *with* a reader was always `head_mismatch` and is now this
  check.
- **The verification report's fixed sentences have names.** `NOTES` and
  `HEALTH_BASES` are exported from `palimpsests.audit.report`, and a report
  carries `note_id` beside each `note` and `basis_id` beside each `basis`,
  so a consumer can show them in another language by name instead of by
  matching English text. The format stays `pala-verification-report/2`:
  the fields are additions, optional in the schema, and a report written by
  0.15.0 still validates.

- `scripts/compare_dist.py`: compares a rebuilt wheel or sdist with a
  published one by contents — member names in order, each member's SHA-256,
  timestamp and mode — and says whether a difference is in the contents or
  in the compression alone.

- **Reading a payload digest back.** `decode_payload_digest(record)` and
  `PayloadDigestView` in `palimpsests.audit.reader`: for a TOOL_CALL or
  TOOL_RESULT, the form (`plain`, `keyed`, `none`), the 32 bytes, the
  `key_id` of a keyed one, and `problem` where a body breaks profile
  §12.2. `pala export` lines of tool events carry the same as
  `payload_digest`. Provisional until 1.0.
- **`palimpsests pala payload-key <chain> --seq N`** prints, for the
  owner, the key of that one record; the segment key is never printed.
  **`palimpsests pala payload-check <chain> --seq N --value FILE
  [--record-key HEX]`** checks a value against a record: exit `0` match,
  `1` mismatch, `3` undecided (no digest, no key, a destroyed key, a key
  that is not 32 bytes, a value with no canonical form). An unkeyed
  digest needs no key. `--raw` digests the file's bytes as they are.
- **`palimpsests pala payload-shred --key-id N`** destroys a segment's
  payload key and notes it on the chain. The key file is destroyed first
  and checked to be gone; `KEY_SHRED` is written after. A destruction
  stopped in between is noted at the next start of the serve or of the
  command. A destroyed key's `key_id` is never given to another key. The
  serve must be stopped while the command runs.

- **Inference profile r10: a keyed payload digest (specification and
  vectors).** Tags 0x001B `EVT_PAYLOAD_KEYED` and 0x001C
  `EVT_PAYLOAD_KEY_ID`, profile §12: HMAC-SHA-256 over the §11 digest of
  a tool's arguments or result, under a key derived for the one record
  from a segment key kept outside the log. A guessed value cannot be
  confirmed from the chain, equal values give unrelated digests, and one
  record can be proved by handing over its value and its record key.
  `EVT_PAYLOAD_DIGEST` keeps its value and meaning. New vectors,
  `payload-keyed-digest-vectors.json`, generated with the standard
  library only and gated in CI; `payload-digest-vectors.json` and every
  record of `inference-vectors.json` are byte-identical. **r10 is now the
  revision named for 1.0** (§9.1). The writer of this release still emits
  r9; nothing it writes or reads changes here.

- **The verification kit has a second track: the inference profile at
  r9.** `docs/specs/pala-1/verification-kit/PROFILE-R9.md` is the task —
  six input files pinned by SHA-256 at the `v0.15.0` tag, a pass bar of
  eight items over the profile's 32-record vector chain and its 37
  payload-digest cases, four cases to construct, and what the vectors do
  not exercise. `fetch-inputs.sh profile` assembles the package;
  `RUN-RECORD-PROFILE-TEMPLATE.md` is the record. The task is registered
  in `INDEPENDENT-VERIFICATION.md` §8 before any run; none is on record.

- **Payload keys.** One key per chain segment, a file of its own in
  `payload-keys` under the configuration directory
  (`PALIMPSESTS_AUDIT_PAYLOAD_KEYS` names another; the serve does not
  start if it is the chain's own directory). A cut takes a new key; a
  restart on a segment uses that segment's key; a key that is gone is
  replaced under a new `key_id` and no `KEY_SHRED` is written for it.
  `palimpsests pala bundle` never includes a key.
- **`PalaWriter(path, payload_keys=PayloadKeyStore(dir))`**, the property
  `payload_digest_mode` and `payload_key_id()`. Without a store the class
  writes the unkeyed form, byte for byte as before.
  `palimpsests.audit.payload_keys` has `record_key`, `keyed_digest` and
  `check_disclosure` (standard library only).
- **The serve says which form it writes**: a line at start, `payload_digest`
  in `GET /v1/pala/status`, `payload_digest_form` in a dry run's
  `would_record`, and four `palimpsests doctor` findings
  (`payload_digest_keyed`, `payload_digest_plain`, `payload_key_missing`,
  `payload_key_readable_by_others`).

### Changed

- **The documents say what a payload digest still tells.** `docs/RETENTION.md`
  no longer says the log keeps personal data out "by construction": the
  payload digest of a tool's arguments or result is an unkeyed SHA-256, so
  a guessed value can be confirmed by anyone holding the chain, equal
  content gives equal digests in every chain, and `KEY_SHRED` does not
  remove a digest. The threat model names both risks as unmitigated in the
  format today. `CLARIFICATIONS.md` C-9 (non-normative) states that a
  `KEY_SHRED` record is a declaration and that erasure requires the
  destruction of every copy of the key. No code and no verifier answer
  changes.

- **A `KEY_SHRED` that names targets** raises no `shred_target_key_mismatch`
  for a target whose keyed payload digest was taken under the destroyed
  key (profile §12.4); for a body key the rule is unchanged.

- **Payload keys are kept beside the configuration directory, not in
  it.** The serve's default key directory is the configuration
  directory's name with `-keys` (`~/.config/palimpsests-keys`), where it
  was `payload-keys` beneath it: the chain is in the configuration
  directory, and a key directory under it was copied and backed up with
  the chain. `PALIMPSESTS_AUDIT_PAYLOAD_KEYS` is now refused when it
  names the chain's directory **or any directory inside it**. No release
  carried the earlier default.
- **The plain-language documents say what a keyed fingerprint is**:
  `docs/START-HERE.md`, the EU AI Act mapping (input data; security and
  privacy), the integration READMEs, and on the site the integrations
  page, the audit-trail page and the mapping on the Article 12 page.

- **`palimpsests serve` writes keyed payload digests by default
  (inference profile r10, §12).** The digest of a tool's arguments and of
  its result is no longer the unkeyed SHA-256 (`EVT_PAYLOAD_DIGEST`) but
  `EVT_PAYLOAD_KEYED` with `EVT_PAYLOAD_KEY_ID`: an HMAC under a key
  derived for the one record from a segment key kept outside the chain.
  Whoever holds a chain and not its keys can no longer confirm a guessed
  value, and equal values give unrelated digests. Every reporting route —
  events, the agent hooks, traces, the wire — is affected alike; reports
  and replies do not change. **A reader from before 0.16 skips the new
  tags and shows these events without a payload digest.**
  `PALIMPSESTS_AUDIT_PAYLOAD_DIGEST=plain` keeps the unkeyed form.
- **The writer names r10** in `WRITER_OPEN` (`…; inference r10`), and the
  packaged inference vectors are at r10: 37 records, the 32 of r9
  byte-identical, with a keyed call and result at `seq` 34 and 35.

### Fixed

- **The consumer canary installs this checkout with the extras the
  consumer asks for.** The workflow named `[pala]` itself. When the
  consumer began to use the SCITT bridge and required
  `palimpsests[pala,scitt]`, its new tests failed here for a missing
  `cbor2` and the canary reported a break that this commit had not made.
  `scripts/consumer_canary.py extras` now reads the extras from the
  consumer's own requirement; an extra this checkout does not define stops
  the canary as broken, not as red.
- The canary's ledger of expected failures is empty: the consumer follows
  0.15, and all 41 lines pass.

- The server's start-up line printed a size threshold as `1.67772e+07`.
  It prints `16777216`: an operator compares that line with what they set.

### Documentation

- **`CLARIFICATIONS.md` C-10: a `seq` written twice, and the body nonce.**
  A `seq` can be written a second time — records lost before they
  reached the disk, a chain restored from a backup and continued, a torn
  tail — so a writer that encrypts bodies under the same key at that
  `seq` repeats an AES-GCM nonce over bytes that may survive outside the
  chain. The entry states the rule (a key that encrypts bodies does not
  outlive the writer's run: a new `key_id` at every resume) and that the
  reference writer, whose bodies are cleartext, is not affected. No
  byte, vector or verifier answer changes; `seal_body`'s docstring
  points to the entry, and inference profile §12.1 (r10) gives the same
  three cases as the reason `boot_id` is in the payload-key `info`.

- **`docs/REPRODUCIBLE-BUILD.md` states where byte-for-byte ends.** A
  rebuild of 0.15.0 from a clean clone of the tag, on a different Python
  3.12 build than the release runner's, gave archives with different
  SHA-256 and identical contents: the compression library decides the
  compressed bytes. The document said a rebuild matches a published file
  byte for byte; it now says to compare hashes first and contents second.
- `docs/compliance/EU-AI-ACT-MAPPING.md`: three rows that still read
  `Shipped (main)` are `Shipped (v0.11)`, and prefix-consistency proofs,
  listed as planned, are `Shipped (v0.12)` — 25 of 27 rows. Checked against
  the published 0.15.0 package.
- The runbook pages are checked against 0.15.0 from PyPI and link to its
  tag. The page on hooks that report nothing gains the refusals the log
  itself keeps since 0.15; the OpenCode page shows the configuration as
  printed with a key set.
- A note, "AI on small devices, and the log they keep": what is hard about
  keeping a record on a device, what PALA-1 does about each part, and what
  is not built.
- `RELEASING.md` records what the first provenance bundle on a GitHub
  Release holds (0.15.0).

- **Runbook: seven more pages**, each run against 0.15.0 from PyPI. A new
  group, "Check and keep the record": check a log for tampering; keep a log
  for six months without filling the disk; hand an auditor one file of
  evidence; prove that a log was only added to. In "Record what an AI agent
  does": LiteLLM, OpenTelemetry traces, the OpenCode plugin. The pages on
  verification, Article 12 and integrations link to them.

- **Site: the Article 12 mapping is on the site.** The page
  `/eu-ai-act-article-12/` promised "requirement by requirement" and sent
  the reader to a file on GitHub for it. The requirement tables of
  `docs/compliance/EU-AI-ACT-MAPPING.md` are now a section of the page,
  built from that file by the site generator, with the count of rows that
  ship computed, not typed. The repository document stays the source and
  keeps what the page leaves out: how each row was verified, what goes
  beyond the Act, and the other frameworks.
- Site: a new page, `/ai-agent-audit-trail/` — what an agent does that is
  worth recording, what makes a log an audit trail, what goes on the
  record, three ways to connect an agent, and what the trail does not
  prove. It is the first page written in markdown under `pages/`.
- Site: one footer on every page. The home page, the product pages and
  the generated pages each had their own list of links.
- Site: the home page states the OpenSSF Scorecard figure with its date
  and links to the live report.

- Site: four product pages changed on 2026-11-22 still showed "Updated 20
  November 2026" and the same date in their structured data. Corrected; a
  test now holds a page's visible date to the date the sitemap gives it.

- Verification kit: the project's website, notes and Internet-Draft are
  no longer off limits during a run. An implementer lists what they read;
  the repository, the package, the documents beside the specification and
  other people's implementations stay off limits.

- **The verification kit answers the questions it used to leave open.**
  What it tests (the core at `pala1-v1.0`, not a package release, not the
  inference profile as revised since, not the SCITT statement); what may
  be used and what may not, by name — including the `palimpsests` package,
  the documents next to the specification and other people's
  implementations; what other reading must be listed; the conditions for
  AI assistance; the eleven values by number and which anchor the seventh
  is checked against; the two ways to report and how each is recorded;
  that a recorded run is published, and under which licence. The frozen
  inputs and their digests are unchanged.
- `INDEPENDENT-VERIFICATION.md` §5.1 lists the fifth run, which the kit
  and the README counted and the record did not show.

## [0.15.0] — 2026-11-22

**The PALA-1 core is unchanged (frozen at v1.0). The inference profile moves
from r6 to r9, and r9 is the revision Palimpsests 1.0 implements.** This
release makes a chain say more about its own writing: a writer records its
opening and its closing, so a stop without a close is visible (r8); reports
the serve refused or rejected are on the chain (r9); payload digests follow
RFC 8785, and a value with no canonical form is recorded without a digest
rather than with a wrong one (r7). The verification report is
`pala-verification-report/2`. A SCITT statement is accepted in one encoding
and has a name, `statement_id`. `palimpsests serve` can cut its chain into
segments, and `palimpsests pala segment-verify` checks the set.

**Breaks a consumer will meet** — each is described under Changed below:

- every chain a writer writes is two records longer per writer run, and the
  head of a closed chain is the hash of its `WRITER_CLOSE` (r8);
- the report format string is `pala-verification-report/2`; an empty
  container without an anchor has the verdict `empty`, not `partial`
  (`docs/specs/report/MIGRATING-1-TO-2.md`);
- the inference profile's companion vectors hold three boots (r9);
- exit code 1 is named `VIOLATION`; the number is unchanged;
- `verify_statement` refuses a statement that is not in the deterministic
  encoding, and one followed by further bytes.

Surface checks for this release: `results/surfaces-2026-11-22.md` (Windows:
the MCP proxy, OpenCode and OTLP) and `results/surfaces-2026-11-22-2.md`
(Linux: LiteLLM, the MCP proxy, Claude Code and OTLP). **LiteLLM and Claude
Code were not checked on Windows; OpenCode was not checked on Linux.** No
probe exists for Codex.

### Security

- **The tools the workflows install are hash-locked.** `build`, `twine` and
  `cyclonedx-bom` in the release workflow — the tools that produce the
  published files — and ruff, bandit, xml2rfc, atheris and the vector job's
  `cryptography` are installed with `pip install --require-hashes` from
  `.github/requirements/`. Before, they were installed at whatever version
  was newest that day. What the tests run against stays unlocked, on
  purpose; `.github/requirements/README.md` says why.
- **CodeQL analyses every pull request and every push to `main`**, for the
  Python source and for the workflows themselves, beside Bandit.

- **A deeply nested tool argument or result no longer removes the record of
  the call.** The canonicalizer recursed once per level, and a value nested
  past about a thousand levels raised `RecursionError`, which the digest
  helper did not catch. On the hook routes a deep `tool_input` left nothing
  on the chain, and a deep `tool_response` left a call without its result —
  and no longer closed as cancelled when the serve stopped. A tool's output
  comes from outside (a page, an API, a file), so whoever controlled it
  could erase the record of the call that fetched it. Now such a value has
  no canonical form and the event is recorded without a digest, as for NaN.
- On the hook routes and on `/v1/pala/events` a call leaves the pending
  table only once its result is written. A result event refused for a
  digest that is not hex used to consume the call; a corrected report now
  lands.

- **A payload digest stands for one value, or there is none** (inference
  profile §11). Two values could share an `EVT_PAYLOAD_DIGEST`:
  `{"id": 9007199254740992}` and `{"id": 9007199254740993}`, because
  RFC 8785 writes every number as a double; and `{"a": 1, "a": 2}` had the
  digest of `{"a": 2}`, because the repetition was gone before the value was
  digested, while a reader that keeps the first value reads another call.
  Now an integer beyond ±(2^53 − 1) and an object that repeats a key have no
  canonical form (RFC 7493 §2.2, §2.3): the event is recorded without a
  digest, as for NaN.
- A report whose own object repeats a key — two tool names, two call ids —
  is rejected (400) on the hook routes, per event on `/v1/pala/events`, and
  for an OTLP/JSON export: there is no one event to record.

- **A writer stopped without being closed is visible** (inference profile
  r8). A crash in the middle of a record left a torn tail, which a resumed
  writer records; a stop *between* two records — a kill, a power cut, which
  can be someone's choice — left no trace. The writer now writes
  `WRITER_OPEN` behind its first `GENESIS` or `BOOT` and `WRITER_CLOSE` as
  its last record, and the reader reports a boot that opened, was followed
  by another boot, and does not end with a close: advisory
  `boot_ended_without_close`. The chain is whole either way; the verdict
  does not change. The last boot of a file is not judged — its writer may
  be writing still.

- **Reports that the serve refused are now on the chain** (inference profile
  **r9**). A client that reported without the key, with an empty one or with
  the wrong one was answered 401 and the calls it meant to report were simply
  absent from the chain; the refusals were counted only in the memory of the
  serving process. A new `EVENT` kind 14 `REPORTS_REFUSED` records, per
  reporting route, how many reports were refused (empty credential apart from
  a wrong one) and how many were accepted: one record at the first refusal on
  a route, at once, and one with the counts when the serve stops. A report
  that was read and rejected — a body that is not a report the route takes,
  one that cannot be read, one that broke the handler — is counted in the
  same record (`EVT_REJECTED`), and the first on a route is recorded at once
  as well. At most three records per route per run, so a request that fails
  cannot grow the chain. Nothing of the refused or rejected request is
  recorded; a dry run writes nothing. The reader states each
  such record as the advisory `reports_refused`; the verdict does not move.

- **A release carries its provenance as a file.** From this version the
  GitHub Release has a `palimpsests.intoto.jsonl` asset beside the wheel,
  the sdist and the SBOM: a Sigstore bundle with a SLSA provenance
  statement naming both distributions by SHA-256, made by a new last job of
  `release.yml`. `gh attestation verify <file> --repo
  Assault-Consulting/Palimpsests` checks a downloaded file against it. The
  PyPI attestations are unchanged; earlier releases have only those.
  `RELEASING.md` has the commands.

- **`verify_statement` accepts one encoding of a statement.** A COSE_Sign1
  signature does not cover how the envelope is written or the unprotected
  header at all, so one signed statement could be written tens of thousands
  of ways — a longer tag, a longer or indefinite array head, longer or
  chunked byte strings, an unprotected header that was not even a map — all
  verifying, all with different hashes. None was a forgery, but a reference
  by digest, a deduplication or a comparison of two copies depended on who
  last touched the bytes. Now the envelope, the protected header and the
  payload must be the RFC 8949 §4.2.1 deterministic encoding, and the
  unprotected header a definite-length map with no label twice, its count
  of entries in the shortest form; anything else is refused. A statement
  with an empty unprotected header then has exactly one sequence of bytes. What the unprotected header holds is not judged: a
  transparency service writes its receipts there.

- **A loss of power no longer removes the last records without a trace.**
  The PALA-1 writer handed each record to the operating system and never
  asked for it to be written out; the kernel does that when it chooses,
  typically within half a minute. A power loss inside that window — an
  accident, or a hand on the switch right after an action — took the
  records with it and left a shorter chain **that verified**. The writer now
  syncs every record to stable storage before the call that wrote it returns
  (`Durability.RECORD`, the default), and on `palimpsests serve` a tool call
  is on disk before the client is told of it. A cut syncs the segment it
  leaves and the segments manifest, which its crash-ordering relied on and
  did not have. On macOS the sync is `F_FULLFSYNC`.

  What it cannot cover is stated in `docs/WRITER-SURFACE.md` §4 and
  `docs/THREAT_MODEL.md` (A8): a drive that acknowledges a sync it has not
  done; whoever can write to the file, for whom an anchor outside the host
  remains the answer; and the chain still does not say that a run ended
  uncleanly.

### Added

- **`assemble_bundle(reader=…)`.** A consumer that holds the chain open
  hands the reader over and the file is not opened again, as with
  `build_report`. The bundle is byte-identical either way; `reader` and
  `anchor_source` together raise `ValueError`.
- **`__all__` on the public channels that had none**: `pala.proofs`,
  `pala.bundle`, `timehealth`, `bootstats`, `pala.selftest` and
  `pala.vectors`. Their result types and format ids are declared with the
  functions (`InclusionProof`, `BundleResult`, `BUNDLE_FORMAT`,
  `CONSISTENCY_FORMAT`, …). The contract test now holds every channel
  module's `__all__` to the surface document.

- **`AuditReader.is_consistent()`** — question one as one answer: the header
  chain verifies, the container walks to its end, every body matches its
  header's digest. The export, the bundle and `pala verify` each had this
  answer; the reader gave only its parts, and a consumer that assembled it as
  `chain_ok and diagnosis is None` reported a whole chain as "not whole"
  whenever its anchor lagged.
- **`Diagnosis.question`** — which of the three questions a diagnosis is
  about: `consistency`, `completeness`, or `None`. There is one diagnosis for
  all three, and `unanchored_tail` and `replaced_or_rolled_back` are findings
  about the anchor, not about the chain. The report carries it as
  `diagnosis.question` (`pala-verification-report/2` is open to added keys).
- **The open vocabularies as data** in `palimpsests.audit.reader`:
  `DIAGNOSIS_PATTERNS`, `DIAGNOSIS_QUESTIONS`, `ADVISORY_CODES`,
  `VIOLATION_CODES`, `MANIFEST_STATUSES` — what the installed build can say.
  A consumer that keeps guidance per pattern or a sentence per code can now
  test that its table covers them.
- `assurance_tier_name` and `time_trust_name` are importable from
  `palimpsests.audit.reader` (the same objects as in `palimpsests.audit.names`,
  which stays), and `palimpsests.audit.report` has an `__all__`.

- **A consumer canary.** `.github/workflows/consumer-canary.yml` runs
  Auditor's own test suite against every commit and pull request of this
  package, and weekly; `scripts/consumer_canary.py` compares what fails with
  a ledger of breaks made on purpose, each with its reason, and fails the
  check on any failure the ledger does not list. It refuses to report at all
  if the suite ran against another copy of the package or ran no tests. A
  signal, not a required check.

- `palimpsests.audit.canonical_json.loads` — `json.loads` that returns a
  `DuplicateKeys` (a `dict`) for an object that repeats a key, so the
  repetition is still in sight when the value is digested;
  `has_duplicate_keys`; `MAX_SAFE_INTEGER`.
- `docs/specs/pala-1/profiles/payload-digest-vectors.json`: 37 cases as JSON
  text — 22 with their canonical bytes and digest, 15 that have none, with
  the reason — for another implementation to check itself against.

- **Inference profile r7.** Additive, and the profile's open issues closed.
  - **`EVT_SOURCE` value 2, `derived-from-telemetry`:** a tool pair written
    from an exported telemetry span. `SOURCE_DERIVED_FROM_TELEMETRY` in the
    writer and the reader; `source_name` gains the name. Value 0 is still
    written as absence, so no existing record changes by a byte.
  - **`MERKLE` records are defined for the profile** (§10): a checkpoint
    whose leaves are the record hashes since the previous checkpoint, that
    one included. This is what `merkle_checkpoint` has written since 0.10;
    the profile said until now that an inference chain should not emit one.
  - **The digests over JSON values use RFC 8785** (JCS, §11): tool arguments
    and results (`EVT_PAYLOAD_DIGEST`) and the engine's configuration
    (`ORIGIN_CONFIG_DIGEST`). `palimpsests.audit.canonical_json` implements
    it, stdlib only, tested against the RFC's own samples.
  - Issues 3 and 5 are recorded as closed: the add-never-renumber rule, and
    `ok` as a return and not a confirmed effect.
  - `inference-vectors.json` gains three records (24 in all); every earlier
    record is byte-identical. The core vectors are untouched.

- **Inference profile r8:** `EVENT` kinds 12 (`WRITER_CLOSE`) and 13
  (`WRITER_OPEN`), §3.3. `KIND_WRITER_CLOSE`, `KIND_WRITER_OPEN` and the
  advisory code in the reader. `WRITER_OPEN` names the release that wrote
  the boot. `inference-vectors.json` gains a second boot, opened and closed
  (27 records; every earlier record byte-identical).
- `PalaWriter(..., lifecycle=False)` writes neither record.

- `PalaWriter.reports_refused(route, *, empty, wrong, accepted=0, rejected=0)`,
  `NativeAudit.reports_refused`, `ReportsRefusedView` and
  `decode_reports_refused` in `palimpsests.audit.reader`,
  `KIND_REPORTS_REFUSED` and the tags `EVT_ROUTE`, `EVT_REFUSED_EMPTY`,
  `EVT_REFUSED_WRONG`, `EVT_ACCEPTED`, `EVT_REJECTED`. The JSONL export carries the counts
  under `reports_refused`.

- **An advisory health section in the report.** `build_report(health=True)`
  and `pala report --health` fill a new `health` key with a fixed-size
  summary of the health channel: boots, the widest gap between anchors,
  wall-clock steps and regressions, drift, open spans. Each group names the
  clock it is measured on. No figure is a threshold and `derive_verdict`
  does not read the section. The HTML page shows it when it is there.
  `health_summary(reader)` returns the same section on its own.

- **COSE alg `-19` (Ed25519, RFC 9864) in SCITT statements.**
  `build_signed_statement(..., alg=ALG_ED25519)` writes it and
  `verify_statement` accepts it, for v2 and v3 alike. It is an addition to
  the set of algorithms, not a new construction: against the same statement
  under `-8` the payload and the `kid` are identical, and one signed byte of
  the protected header differs. Statements under `-7` and `-8` are unchanged,
  and the builder's default is still `-7`. A verifier from before 0.15
  refuses a `-19` statement as an unsupported algorithm. Vector:
  `docs/interop/scitt-statement-vector-alg19.json`. No independent party has
  yet reproduced a `-19` statement (`docs/INTEROP-SCITT.md` §9).

- **The SCITT statement API is a public channel** (channel 8 of
  `docs/INTEGRATION-SURFACE.md`), with a contract and a contract test:
  `build_signed_statement`, `head_payload`, `verify_statement`,
  `StatementCheck`. It needs the `[scitt]` extra; a key is a `cryptography`
  key object the caller loads; it verifies statements and never receipts.
- **`StatementRefused`, with a `code`.** Every statement `verify_statement`
  does not accept raises it — 18 codes, listed in `STATEMENT_REFUSAL_CODES`
  and in the surface document. It is a `ValueError`, so `except ValueError`
  keeps working. The code names the check that failed, never a cause.

- **Refusal vectors for SCITT statements:**
  `docs/interop/scitt-statement-refusal-vectors.json`. A refused
  statement for every one of the 19 refusal codes, 64 cases in all: sixty
  are a published statement with one change, four are inputs that are not
  a statement. Each carries the code `verify_statement` refuses it with;
  the file states the order of the checks, the keys as JWK and the record
  hashes of the chain the root cases are verified against. Another
  verifier can compare its refusals with these without running this
  package. The file regenerates byte for byte from the three published
  statement vectors, which are unchanged (`docs/INTEROP-SCITT.md` §10).

- `StatementCheck.statement_id`: the SHA-256 of the statement with its
  unprotected header emptied. The hash of the bytes as built; unchanged when
  a receipt is attached. The name to refer to a statement by.
- Two refusal codes: `non_deterministic_encoding` and
  `unprotected_header_malformed` (21 in all).
- `docs/interop/scitt-statement-identity-vectors.json`: the id of each
  published statement, and six statements that verify with something in
  the unprotected header and keep the same id.
- 20 cases in `scitt-statement-refusal-vectors.json` for the two codes
  (84 in all). The 64 cases published before keep their ids, bytes and codes.

- **A segment check says what the manifest declares of the segment:**
  `SegmentCheck.declared_first_seq`, `declared_last_seq` and
  `declared_head`, for every listed segment, present or not. A segment
  deleted under retention was reported by file name alone; the records it
  held and its head are in the manifest, and are now passed on as declared.
- **Live reading is a declared channel, provisional:**
  `palimpsests.audit.tailing.TailingReader`, `TailEvent` and the new
  `TAIL_EVENT_KINDS` are channel 9 of `docs/INTEGRATION-SURFACE.md`, under
  the contract test. "Provisional" is a stability class introduced with it:
  the surface may change in a minor release, named in the changelog. It
  becomes public, or says why not, before 1.0.

- **`palimpsests serve` can cut its chain into segments.** The writer has
  rotated since 0.11, but the serve had no way to ask for it: its chain was
  always the one file `serve.pala`, kept whole or lost whole.
  `PALIMPSESTS_AUDIT_ROTATE_BYTES`, `PALIMPSESTS_AUDIT_ROTATE_RECORDS` and
  `PALIMPSESTS_AUDIT_ROTATE_AGE` set the thresholds;
  `PALIMPSESTS_AUDIT_RETENTION` declares the retention of closed segments in
  the chain. Sizes take `KiB`, `MiB`, `GiB`; durations `s`, `m`, `h`, `d`. A
  value that cannot be read stops the serve. Nothing deletes a segment: that
  stays the operator's act.
- **`palimpsests pala segment-verify <manifest>`** verifies a segmented chain
  as one set — every segment on disk, every seam, and the segment still being
  written. Exit 0 complete, 2 consistent with segments missing, 1
  inconsistent, 3 not a manifest. `--json` gives
  `pala-segment-set-verification/1`. Before, the set could be verified only
  from Python (`verify_segment_set`).
- `GET /v1/pala/status`: `chain.segment` (the file being written) and
  `chain.rotation` (the policy in force, or `null`).

- **`decode_shred(record)` and `ShredView`** in `palimpsests.audit.reader`: a
  KEY_SHRED record's erasure note as fields — `reason` and `reason_name`,
  `target_seqs`, `detail`, and the destroyed `key_id` (inference profile §8).
  The published vectors have described that body since r2 and the reader
  returned none of it. It is the note as the writer declared it; whether the
  named records exist and carried that key is still what
  `shredded_targets()` and the `shred_target_*` advisories answer.
  `DecodedRecord.detail` is unchanged — it is `EVT_DETAIL` on an EVENT or
  SAFETY body and stays `None` on a KEY_SHRED.

- **The writer has a contract: `docs/WRITER-SURFACE.md`.** What is declared
  (`palimpsests.audit.pala_writer.__all__`), the rules of a chain's life,
  the record each method writes, what the writer guarantees — what it writes
  verifies; one process, many threads; a torn tail is truncated and recorded
  — and what it does not: **it does not `fsync` each record**, so a power
  loss can lose the last ones. Public and experimental until 1.0;
  `tests/test_writer_surface.py` holds the document to the code, the table
  of methods included.
- **`palimpsests.audit.testing` — damaged chains for a consumer's tests.**
  Eight builders, each one named defect made from a well-formed chain
  (`alter_body`, `break_link`, `violate_must`, `remove_record`,
  `drop_first_records`, `drop_last_records`, `cut_mid_record`,
  `not_a_container`), and `DAMAGE`, which states what the reader reports for
  each. A consumer no longer rewrites bytes at offsets copied from the
  specification, or goes without the case: `seq_gap` and `record_violation`
  could not be built through the writer at all.
- `PalaWriter.incident_candidate(..., return_seq=True)` returns
  `(seq, record_hash)`, like `tool_call` and the guards: an `OVERSIGHT_ACK`
  names its candidate by seq, and `writer.seq - 1` read afterwards can be
  another thread's record.

### Changed

- **A report and a bundle hold no path of the machine that made them.**
  Read against an anchor file, the report's `anchor.source_detail` and the
  bundle's `verification.json` carried the file's full path — a directory
  layout and often a user name, in the two documents made to be sent. They
  carry the file's name now, as the report already did for a segments
  manifest; an attempt's `error` that quoted the path names the file too. A
  bundle is therefore the same bytes on any machine. `Verification.anchor`
  and `anchor_attempts` of the reader are unchanged and still carry the
  path, locally.

- **Inference profile §11: a value nested deeper than 128 arrays and objects
  has no canonical form.** `canonical_json`, `canonical_tool_args_digest`
  and `canonical_config_digest` raise `ValueError` for one;
  `palimpsests.audit.canonical_json.MAX_DEPTH` is the limit. RFC 8785 sets
  none and canonicalizers differ past their own.
- An OTLP/JSON body nested too deeply to read is answered 400, and a span
  attribute that is such JSON is recorded without a digest rather than
  digested as a string.

- **Exit code 1 is named `VIOLATION`, not `TAMPERED`.** The number is
  unchanged. The check was made and did not hold; a file cut short by a
  crash, a text file that was never a log and a log someone altered all exit
  1, and nothing in the tool can tell them apart — so the name no longer
  picks one. The verdict was already `violation` and the diagnoses already
  state consistency, never intent; the exit code's name and `--help` now do
  too. `palimpsests audit verify` prints `VIOLATION: …` where it printed
  `TAMPERED: …` — the one change to output; anything that matches that word
  should read the exit code instead. `EXIT_TAMPERED` stays importable as an
  alias of `EXIT_VIOLATION`.

- `canonical_json`, `canonical_tool_args_digest` and
  `canonical_config_digest` raise `ValueError` for an integer beyond
  ±(2^53 − 1); before, it was digested as the nearest double. A number
  written with a fraction or an exponent is a double as it stands and is
  digested as before.
- The reporting routes read the request body themselves. A body that is not
  JSON, or not one object, is answered 400 in the serve's error shape
  (`{"error": {"message", "type"}}`); before, the framework answered 422
  with its own. A report is read whatever its `Content-Type`.

- **The package describes itself by what it is for.** The PyPI summary is
  "Tamper-evident audit log for AI agents and local LLMs (PALA-1),
  verifiable without the decryption key", and the keywords lead with the
  audit log. The summary described a local inference engine and no keyword
  mentioned an audit. The README's opening sentence follows.

- **A pair recorded from an OpenTelemetry span is marked
  `derived-from-telemetry`**, not `reported-by-client`. A span is exported
  after the tool returned and carries the call and its outcome together, so
  the pair's place in the chain is when the export arrived, not when the
  call was made — which a reader could not tell from the mark it had.
  Records already written keep value 1. `source_name` is an open
  vocabulary; a consumer that branches on exactly two names meets a third.
  `palimpsests doctor otel` accepts either mark, so it still passes against
  an older serve; the surface checker's `otel` probe expects the new one.
- **`ORIGIN_CONFIG_DIGEST` is computed by a new rule.** It was SHA-256 over
  `key=value` lines with each value as Python's `str()` printed it —
  reproducible only from Python, and not canonical for a nested value. It is
  SHA-256 over the configuration as one RFC 8785 object. **Every
  configuration digest differs from the one 0.14 wrote for the same
  configuration**, so a chain that spans the upgrade shows a new origin at
  it. Digests written before compare among themselves, under the earlier
  rule, which the profile records.
- **`EVT_PAYLOAD_DIGEST` is pinned to RFC 8785.** It was SHA-256 over what
  `json.dumps` printed with sorted keys. For a value with no float and no
  key outside the Basic Multilingual Plane that is the same bytes, and the
  digest is unchanged. With a float it differs: `1.0` was digested as `1.0`
  and is digested as `1`, as every other JSON implementation writes it. An
  integer beyond 2^53 is digested as the double nearest to it. A value with
  NaN or an infinity is refused with `ValueError`.

- **Every chain a writer writes is two records longer per writer run**, and
  record counts and seqs move accordingly: `GENESIS` is followed by
  `WRITER_OPEN`, and `close()` appends `WRITER_CLOSE`.
- **The head of a closed chain is the hash of its `WRITER_CLOSE`.** A head
  read from a running writer — or from `GET /v1/pala/status` — and then
  anchored is the anchor of a chain one record shorter: the closed file
  extends one record beyond it and is not complete against it. Anchor after
  the close. `palimpsests serve` prints the closing head when it stops;
  `head` and `seq` stay readable on a closed writer.
- The companion vectors hold two boots.

- The inference profile vectors hold a third boot with the two records
  (32 records, `profile_revision` `r9`); the first 27 records are
  byte-identical to r8. A consumer that pins the number of records, boots or
  advisory codes has to move.
- A refused request on a reporting route now writes one record at its first
  occurrence per route per run, and so does a rejected one; earlier they
  wrote none.

- **The verification report is `pala-verification-report/2`.** The format
  id moves once, for everything that waited on it — `/1`'s schema is closed,
  so nothing could be added to it. What a consumer does about it:
  `docs/specs/report/MIGRATING-1-TO-2.md`.
  - **A fourth verdict, `empty`**, for a container with no records: nothing
    was checked, and nothing was found intact. It was `partial` before —
    and, checked against the head of an empty chain (32 zero bytes),
    `sound`. An empty file that misses a supplied anchor is still a
    `violation`. A consumer that gates treats `empty` as it treats
    `partial`: not a failure, not a pass.
  - **Violation codes**: `chain.violation_codes`, parallel to
    `chain.violations`, and `diagnosis.code`. The code is what to branch on.
  - **The manifest's identity**: the `manifest` block names the segments
    manifest a diagnosis was decided against — file name, status, the
    SHA-256 of the bytes read — or is `null`.
  - **The format is open**: a release may add a key; none is removed,
    renamed or given another meaning without a new id. The verdict set
    stays closed.

  `/1` is no longer written and is still read: its schema ships in the
  wheel beside the new one, `derive_verdict` answers a `/1` report by the
  rule it was written under, and `render_html` renders one.
- **`pala verify` gives the report's verdict for an empty file.** It says
  the container holds no records instead of `0 records, chain intact`,
  `--json` carries `"verdict": "empty"`, and the exit code is 2. With
  `--anchor` set to 32 zero bytes it exited 0, `verified`, before. The two
  commands now follow one rule in one order, and a test holds them together.

- **The report has one more top-level key, `health`,** `null` unless it was
  asked for. `pala-verification-report/2` is open to added keys; a consumer
  that compares the exact set of top-level keys sees the new one.

- **A key that is not of the type the algorithm means is refused**
  (`key_type_mismatch`, a 19th refusal code). `-8` and `-19` mean Ed25519
  and `-7` means P-256. A statement signed with Ed448 under `-8` verified
  against the Ed448 key, while its `kid` was computed as if the key were
  Ed25519; it is refused now, and the builder raises `ValueError` rather
  than write one. A verification key of the wrong type, a private key or no
  key was reported as `signature_invalid`; it is `key_type_mismatch` now. A
  wrong key of the right type is still `signature_invalid`.

- **A statement followed by further bytes is refused** (`trailing_bytes`).
  It verified: the decoder read one item and ignored the rest, so an
  artifact that was a statement plus something else passed as the statement.
  The same holds inside the signature: a protected header or a payload that
  is a CBOR map followed by more bytes is refused, where a payload of that
  kind was reported as `not deterministic` and accepted. What follows a map
  can be a second map, and a reader that takes the last item reads other
  values — the reason a repeated key is refused. The published statements
  and vectors are unaffected.
- **`check_statement_against_head` is deprecated**; use `verify_statement`,
  whose result carries `.payload`. It emits a `DeprecationWarning` and goes
  at 1.0.

- **A payload that is not in the deterministic encoding is refused**
  (`non_deterministic_encoding`). Before, it was accepted and reported as
  `payload_encoding == "not deterministic"`. `payload_encoding` is now always
  `"deterministic"`; the field stays until 1.0.
- A statement whose protected header is not in the deterministic encoding
  is refused; before, it was accepted without a word.
- Every statement this package builds, and every published statement
  vector, verifies as before: they were already in the one encoding.

- **A serve whose chain was ever cut continues at its live segment**, found
  from the manifest, whatever the rotation settings are now. It does not start
  if the manifest is there and that segment is not: starting again at
  `serve.pala`, a closed segment, would write a second history.

- **`palimpsests.cli.EXIT_TAMPERED` emits a `DeprecationWarning`.** It was
  kept as a silent alias of `EXIT_VIOLATION` when the name changed; it now
  says it goes in 1.0. The value is the same, 1.

- **Writing a record is slower by one disk sync** — hundreds of microseconds
  to a few milliseconds, by the disk. Measured on one virtual disk, through
  the writer: 83,000 records/s with no sync, 5,100 with a sync per record,
  80,000 with `group:0.05`; a physical disk that honours the sync will be
  slower per record than this one. For a chain where that matters there are
  `Durability.group(seconds)` — a bounded window — and `Durability.OS`, the
  behaviour before 0.15.
  `palimpsests serve` takes the policy from `PALIMPSESTS_AUDIT_DURABILITY`
  (`record`, `group`, `group:<seconds>`, `os`), refuses to start on a value
  it cannot read, announces a relaxed policy at start-up, states it in
  `GET /v1/pala/status` (`chain.durability`), and `palimpsests doctor` flags
  it (`serve_durability_relaxed`).
- `PalaWriter.close()` is idempotent, and raises if its last sync fails —
  after releasing the file and the lock.

### Fixed

- **The evidence bundle says when a log does not hold together.**
  `verification.json` in a `pala-bundle/1` archive carried the header
  chain's answer and nothing about bodies, so a body altered after writing
  was bundled under `chain_ok: true` with no mark, and `pala bundle` printed
  `chain verdict inside: sound`. And a source cut in the middle of a record
  made the assembler fail and write nothing, where its own documentation
  promised that a damaged chain bundles too. Now `verification.json` carries
  `container` (the walk and the check of every body against its header's
  digest — the same object as the report's section), `violation_codes`, and
  **`consistent`**, the one answer to read; a torn source bundles its whole
  records and says where the walk stopped. `pala verify` was right
  throughout. **A bundle made by 0.10 to 0.14 has `chain_ok` covering the
  headers only: run `pala verify` on its `records.pala`.**

- **`assemble_bundle` read the source file whole into memory and then
  mapped it as well.** It reads through the reader's mapping now.
- **A range of inclusion proofs rebuilt its checkpoint's whole tree for
  every record.** `range_proofs`, and so `pala bundle`, cost the size of the
  range times the size of the checkpoint window. On a chain of one million
  records checkpointed every 50,000, a bundle of 1,000 records took 63 s; it
  takes 9 s, nearly all of it the verification of the whole file, and the
  proofs are the same bytes. Each window's tree is built once now.
  `docs/INTEGRATION-SURFACE.md` states what a bundle costs: it is for a
  selection, and a bundle of that whole chain does not fit in 8 GB.
- The bundle read four header fields at offsets written out in its own
  module. It takes them from the codec's field map (`HEADER_FIELDS`), like
  the rest of the package.

- **`build_report` no longer holds the file twice.** Called without a
  `reader` — as it must be when an anchor is given — it read the whole file
  into memory and then mapped it as well. The digest and the size now come
  from the one mapping; the report is byte-identical.

- **Ten modules read header fields at offsets written out beside the code**
  — `unpack_from("<Q", hb, 12)`, `hb[20:36]` — a second statement of the
  header's layout that the codec's contract test did not reach. Each now
  takes the field from the codec's field map by its name
  (`palimpsests.audit._header_fields`): the health channel, the export, the
  proofs, the checkpoints, the segments and their set, live reading, the
  writer's resume scan and the bundle. A test scans those modules for a
  literal offset. No behaviour changes: bundles and reports are
  byte-identical, and the timings on a million-record chain are the same.

- A writer named the wrong profile revision in its own `WRITER_OPEN` record:
  `inference r8`, while it wrote r9's records. It now names r9, and a test
  holds that statement to the profile document and the packaged vectors.

- **The release tools' lock file could not be installed on the Python the
  release runs on.** An automated update had recompiled
  `.github/requirements/release.txt` for one interpreter and dropped the
  pins that carry a marker, `typing-extensions` among them; `pip install
  --require-hashes` then refused it on Python 3.12. The release workflow
  runs only on a tag, so nothing had run it. The file is recompiled, and a
  `release-rehearsal` job in `ci.yml` now runs the release workflow's build
  job — same Python, same lock file, same commands — on every change.

- **`verify_statement` raised four other kinds of exception on malformed input**
  where it promised `ValueError`: `CBORDecodeEOF` and `CBORDecodeError` on
  bytes that are not CBOR, `TypeError` and `AttributeError` on a message of
  the wrong shape, and `TypeError` on a signed payload or protected header
  whose keys mix integers and text. All are `StatementRefused` now. A run of
  6,000 single-byte mutations of valid v2 and v3 statements is in the suite:
  the verifier answers every one, accepted or refused.

- **A damaged segment is an answer, not an exception.**
  `verify_segment_set` raised `MalformedRecord` when a segment of the set was
  cut in the middle of a record, though everything but "not a manifest" is
  meant to be an answer. It now reports that segment as not verified, says
  why, and judges the others on their own.
- **`verify_segment_set` does not follow a manifest entry that names a
  path.** An entry whose `file` is not a plain file name — a directory above,
  an absolute path — is not read, and the set is not called consistent on
  the strength of it.
- **`pala segment` looks before it cuts.** A source cut in the middle of a
  record made it fail after writing the segments before the cut — files on
  disk and no manifest. It now walks the source first and refuses, writing
  nothing (exit 3). And it printed `every segment verifies alone` whatever
  the source was; it now verifies the set it wrote and says so only when it
  holds — a chain that does not verify is still segmented faithfully, and
  the command says that the segments do not verify.
- **A consistency-proof document of the wrong shape is one error.**
  `ConsistencyProof.from_json` raised `KeyError`, `TypeError` or
  `AttributeError` depending on what was wrong, and read `2.7` as 2 and
  `true` as 1. It raises `ValueError` for anything not of the format's shape
  and coerces nothing; `pala consistency-verify` exits 3 instead of printing
  a traceback for JSON that is not an object. A well-shaped document that
  does not hold still reads and verifies `False`.

- `scripts/check_surfaces.py`: a probe's client no longer inherits the
  variables of a client session the checker is started from. Run from inside a
  Claude Code session, the `claude-code` probe went RED with no hook post at
  all: the probe's own client took itself for part of that managed session and
  held every hook. The surface was intact.

### Documentation

- **`pala-bundle/1` has a specification**, `docs/specs/bundle/pala-bundle-1.md`:
  the archive, each member's keys, what a damaged source produces, and how
  to re-verify a bundle without the assembler. The format is declared open —
  keys are added, never removed, renamed or given another meaning. Every key
  a 0.10 bundle had is kept and unchanged; the three members other than
  `verification.json` are byte-identical to what 0.14.1 writes.

- The verification kit's README states the count of independent
  implementations on record: five, three of them from outside the project.

- `docs/ROADMAP.md` revised for 0.15: where the project stands, and what
  is left before 1.0.

- **Inference profile r9 is named as the revision Palimpsests 1.0
  implements** (profile §9.1). From this release r1–r9 are not edited in
  place — a correction is a new revision — their vectors keep their bytes,
  and later revisions only add. No open issue is carried into 1.0; what the
  profile cannot say is stated as a limit where it applies.

- **`RELEASING.md` describes the release as it is done.** The checklist now
  covers what the last three releases learned outside it: the surface check
  before a release, gathering the changelog fragments, staging by path,
  tagging the release commit by its hash, checking the published package from
  a clean environment, patch releases, and what not to do when something is
  wrong after the tag. The fragments are gathered by
  `scripts/assemble_changelog.py`, which lived outside the repository until
  now; it refuses, and writes nothing, on a fragment it cannot place, and the
  test suite runs the same parse on every change.

- `docs/INTEROP-SCITT.md` §11, "One statement, one encoding, one name": the
  rule, the id, what the id is not, and what it does not settle (which bytes
  a transparency service hashes into its log is that service's rule).

- **`pala-segments/1` has a specification**,
  `docs/specs/segments/pala-segments-1.md`: its two writers and how their
  manifests differ, every key, what a reader checks and what it does not
  follow. The format is declared open to added keys. `consistency-proof.md`
  now separates a document that is not of the format's shape from one that
  is and does not hold.

- **The serve's HTTP surface has a contract:** `docs/SERVE-SURFACE.md`. The
  reporting routes (`/v1/pala/events`, the two hook routes), the bearer
  check, the dry run, `GET /v1/pala/status` (`pala-serve-status/1`) and the
  doctor's JSON (`pala-doctor/1`) are **public** from 0.15, with their
  request and reply shapes written down and held by
  `tests/test_serve_surface.py`. `POST /v1/traces` is **provisional**: it
  reads the OpenTelemetry GenAI conventions, which are not stable. The
  OpenAI-shaped routes are **compatibility**: what is promised about them
  is what the document states. No behaviour of the serve changes.

- **A runbook on the site, `/runbook/`.** One task per page, in steps, each
  saying what it needs, how to check that it worked, what it does not record
  and when it was last checked: a local OpenAI-compatible server, a long chat
  on a small model, a local model in OpenCode, Claude Code tool calls, Claude
  Code hooks that report nothing, and MCP tool calls. The pages are built by
  `scripts/build_notes.py` from `runbook/*.md`, and the build now stops on a
  link to a page of the site that does not exist.

- **palimpsests.dev: one pass for search engines, link previews and
  assistants.** The menu no longer disappears on a phone; small text is at
  least 12.8 px and its contrast at least 4.5:1; every page has a `main`
  landmark, a skip link and headings that do not skip a level. Titles fit
  60 characters and descriptions 155, checked by the build. Product pages
  open with an answer, state when they were updated, carry three to five
  questions with matching structured data, and list the notes that belong
  to them; each note says what to read next. A link preview image, a
  favicon and a touch icon exist; `robots.txt` names the crawlers it means;
  there is a 404 page and a `security.txt`.
- The home page's structured data states the released version and its date,
  written from `CHANGELOG.md` by `scripts/build_notes.py` — a step in
  `RELEASING.md`, held by a test.

- **The size envelope is measured.** `docs/INTEGRATION-SURFACE.md` gives time
  and peak memory of `pala verify`, `pala export`, `pala segment` and
  `pala bundle` on a chain of one million records: 7–23 s and 0.3–0.6 GB
  for all but a large bundle.

- **A support policy** in `SECURITY.md`: which versions receive fixes now
  and from 1.0, target times for acknowledging, assessing and fixing a
  reported vulnerability, what counts as critical for an audit log, when a
  report is disclosed, and that a critical problem reported by someone
  running Palimpsests comes before planned work.
- **A deprecations table** in `docs/INTEGRATION-SURFACE.md`: each name on
  its way out, since when, until when and what to use instead. A test
  holds the table to the code in both directions. Reading what earlier
  releases wrote is stated as not deprecated.

- Surface check on Linux before 0.15 (`results/surfaces-2026-11-20-2.md`):
  LiteLLM 1.110.2, the MCP proxy, Claude Code 2.1.329 and pydantic-ai 2.71.0
  over OTLP, four GREEN. The first run of the day and its false RED are kept
  and explained in `results/surfaces-2026-11-20-notes.md`.
- Surface checks at the state being released (2026-11-22): Windows
  (`results/surfaces-2026-11-22.md`) — the MCP proxy, OpenCode 1.19.6 and
  OTLP GREEN; LiteLLM and Claude Code not checked there. Linux
  (`results/surfaces-2026-11-22-2.md`) — LiteLLM 1.110.2, the MCP proxy,
  Claude Code 2.1.329 and OTLP GREEN; OpenCode not checked there. Every
  surface is GREEN on at least one platform; **LiteLLM and Claude Code are
  unchecked on Windows in this release.**

## [0.14.1] — 2026-11-14

**A patch release: no format changes, nothing removed.** The wire, the
report format and the vectors are those of 0.14.0.

**It fixes the record export.** `pala export` printed a record's body
without checking it against the digest in its header, so a body altered
after writing was shown unremarked under a summary that said `chain_ok`;
and a container cut in the middle of a record made the export fail and write
nothing. `pala verify` was right throughout. **If you relied on an export
made by 0.8 to 0.14.0, its `chain_ok` covered the headers only: run
`pala verify` on the log itself.**

It also ships what was ready and purely additive: `palimpsests doctor`, with
the serve's status route and the dry run behind it — does an integration's
reports reach the serve; the fixed header's field map and the record export
(`pala-jsonl/1`) in the declared reading surface. Surface checks for this
release: `results/surfaces-2026-11-14.md` (Windows) and
`results/surfaces-2026-11-13.md` (Linux).

### Added

- **`palimpsests doctor <integration>`** (R1, part 3): does an integration's
  reports reach the serve? For `claude-code`, `codex`, `opencode`, `litellm`,
  `mcp` or `otel` it reads the serve's status route, runs a dry run of the
  integration's route — the real key check and parsing, nothing written to
  the chain — and reads the client's configuration where it can. Each finding
  has a code, a level and a fix. It names the three silent losses measured in
  this repository's runs: Claude Code's empty bearer (a hook header that uses
  a variable not listed in `allowedEnvVars`), a client holding another key,
  and a route nothing has reached — with, for Codex, the reminder that an
  untrusted hook is skipped without a word. Exit code 1 if anything failed;
  `--json` for machines (`pala-doctor/1`). It writes nothing: not to the
  chain, not to any client's files.

- **A dry run of the ingestion path** (R1, part 2). A request to
  `/v1/pala/hooks/claude`, `/v1/pala/hooks/codex`, `/v1/pala/events` or
  `/v1/traces` carrying `X-Palimpsests-Dry-Run: 1` passes the real bearer
  check and the real ingestion code, and the reply says what would have been
  recorded (`would_record`) — while the chain, the pending calls and the
  accepted counters stay exactly as they were. A check of an integration can
  therefore exercise the whole path without putting a call nobody made onto
  an append-only audit chain. The status route counts dry runs apart from
  accepted reports.

- **`GET /v1/pala/status`: what reached the serve** (R1, part 1). Per
  ingestion route (`/v1/pala/hooks/claude`, `/v1/pala/hooks/codex`,
  `/v1/pala/events`, `/v1/traces`): requests accepted, refused by the bearer
  check — an empty bearer counted apart from a wrong one — and rejected
  otherwise, with the time of the last of each; the pending tool calls; the
  chain's length and head. A client whose reports are refused or never sent
  looks normal from its own side — measured in runs R1 (Claude Code, empty
  bearer), R2 (Codex, untrusted hooks) and OpenCode run 3 (no key, 401) —
  and these counters let an operator tell the three apart. Behind the same
  bearer as every route; writes nothing to the chain. The shape
  (`pala-serve-status/1`) is experimental until the HTTP surface gets a
  stability class.

- **The fixed header's field map is in the reading surface.**
  `HEADER_FIELDS`, `HeaderField` and `FIXED_HEADER_LEN` are re-exported from
  `palimpsests.audit.reader` and held by the contract test. 0.14 gave a
  consumer a record's stored bytes and both TLV maps, but the map of the 156
  fixed bytes those spans sit after stayed in `pala.codec`, outside the
  surface — so a byte view could name every TLV and none of the sixteen
  header fields. The map has existed since 0.9; this declares it. A test
  holds it to the decoder on real records: each field unpacked from the
  stored bytes equals what `header_at` gives. Requested by Auditor.

- **The record export is in the declared surface.**
  `palimpsests.audit.export.export_jsonl` and its format `pala-jsonl/1` join
  channel 2 beside the report, with an `__all__`, a contract test and — for
  the first time — a description of the format
  (`docs/specs/export/pala-jsonl-1.md`). The format is open: keys may be
  added, none removed or renamed. Requested by Auditor.
- **A line carries what the reader decodes**: `outcome` / `outcome_name` on a
  tool result, `disposition` / `disposition_name` and `operator_id` on an
  oversight acknowledgement, and `detail` — each present only where the
  record has it, as `source` already was. A consumer of the export no longer
  reads a TLV's hex to learn whether a tool result was `ok`, `error` or
  `unobserved`.
- **The summary says more, and says what it did not check**:
  `violation_codes` beside the sentences; `well_formed`, `malformed`,
  `bytes_parsed`, `bytes_total`; `body_digest_mismatches`; `consistent` —
  `pala verify`'s consistency, by the same rule; and
  `completeness_checked: false`, since the export reads no anchor.
  `export_jsonl` takes any bytes-like object, a file's mapping included.

### Fixed

- **The HTML report does not call an empty container "sound as far as
  checked".** For an empty file read without an anchor the report's verdict
  is `partial` (format `/1` has no other word for it), and the page printed
  the general gloss for `partial` beside it. With the `empty_container`
  diagnosis the page now says the container holds no records — nothing was
  checked, and nothing was found intact. The verdict and the report's JSON
  are unchanged; `/2` gives this case its own verdict. Raised by Auditor.

- **The export marks a body that is not the one its record binds.** It
  decoded and printed bodies without checking them against the digest in
  their headers, so a body altered after writing was shown, unremarked, under
  a summary that said `chain_ok` — while `pala verify` reported the mismatch
  for the same file. Such a line now carries `body_digest_mismatch`, the
  summary lists its seq, and `consistent` is `false`. `chain_ok` keeps its
  meaning: the header chain.
- **The export no longer fails on a container cut mid-record.**
  `export_jsonl` raised `MalformedRecord` — and `pala export` printed a
  traceback and wrote nothing — for a file whose last record was incomplete:
  a writer caught mid-write, or a crash. It now exports every whole record
  and says in the summary where the walk stopped, as its own description
  always promised.
- **The export's memory no longer grows with the chain.** It decoded every
  record into a list before writing the first line: 448 MB for 200,002
  records of tool loops (42 MB on disk). It now reads, writes and forgets one
  record at a time — 77 MB on the same chain, 42 of them the file itself.

- **Generators write LF on every platform.** The six generators of
  committed, byte-compared artifacts — the core, inference and consistency
  vectors, the SCITT statement v3 vector, the site's notes and the
  compatibility table — wrote text with the
  platform's newline, so on Windows a regenerated file was CRLF and no longer
  equal to the committed one; for the vectors, whose digests are pinned in
  recorded verification runs, a commit of it would have changed published
  digests. Each write now names `newline="\n"`; a test checks the source, and
  finds every `gen_*.py` / `build_*.py` itself so none is left off the list.
  Regenerating on Linux changes no byte. Found during the 0.14.0 release.
- **Every generated, byte-compared artifact checks out unconverted.** The
  other half of the same defect: `.gitattributes` exempted the core and
  inference vectors from line-ending conversion, but not the consistency
  vectors, the SCITT statement vectors (bridge run B3 had recorded a CRLF
  checkout's digest beside the real one), the generated site or
  `COMPATIBILITY.md` — so a Windows runner (autocrlf on) checked them out as
  CRLF and the comparison failed against LF output. They are now `-text` or
  `eol=lf`, and a test checks the attributes. Reproduced with an autocrlf
  checkout on Linux: the two Windows CI failures before, the full suite green
  after.
- **Two lock tests named the wrong process on Windows.** They expected the
  `Popen` pid in the lock's message; a venv's `python.exe` on Windows is a
  launcher whose child takes the lock. The holder now reports its own pid and
  the tests compare with that, exactly as before on every platform.
- **`.gitignore` covers any venv name** (`.venv*/`, `venv*/`). Hatchling builds
  the sdist from these rules, and a local build in `.venv-something/` put it in
  the archive (81 MB). Published artifacts are built by CI from a clean
  checkout and were not affected.

### Documentation

- Every integration's README names its `palimpsests doctor` check after the
  install steps, with what the check reads for that client and the silent
  loss that client is prone to.

- Surface check before the release, from `main` after the ingestion routes
  were refactored for the dry run: LiteLLM 1.109.1, the MCP proxy, Claude
  Code 2.1.319 and pydantic-ai 2.68.0 through the OTLP exporter, on Linux —
  four probes, four green (`results/surfaces-2026-11-13.md`, with its notes).
  In `integrations/COMPATIBILITY.md`, rows that share a note now share its
  number.

## [0.14.0] — 2026-11-09

**Additive for the wire — the PALA-1 core is unchanged (frozen at v1.0);
the inference profile is unchanged (r6).** The reading surface grows what
its first consumer measured it needed: `verify()` reads references in place
on an agent's log, a record's fields, stored bytes and TLV maps are read
without decoding it, a segmented chain is verified as one set, and chain
violations carry codes beside their sentences. The SCITT statement verifier
is stricter after the first outside reading of construction v3. Surface
checks for this release: `results/surfaces-2026-11-07.md` (Windows) and
`results/surfaces-2026-11-08.md` (Linux, `claude-code`).

### Added

- **`integrations/COMPATIBILITY.md`**, generated by
  `scripts/build_compatibility.py` from the surface checker's dated reports in
  `results/` and the real-traffic run records: which client version was
  checked against which integration, on what machine, when, with what
  result, each row linked to its source. A known checker defect is noted
  beside the row it affected, never edited into the report. A test holds the
  committed table to a fresh build.
- The surface checker's report now opens with a `Machine:` line (system,
  Python, palimpsests version), which the table reads.

- **`palimpsests.audit.report_html.render_html`** joins channel 2 beside
  `build_report`: the package's HTML page for a report's `.data`. The page is
  a rendering, not a format — its markup carries no contract and may change in
  any release; the JSON is the machine-readable form. Requested by Auditor.

- **`palimpsests.audit.segment_set.verify_segment_set(manifest_path)`** (U18):
  a segmented chain verified as one set against its `pala-segments/1`
  manifest — each segment from its declared start, its bodies, its head and
  seq range against the manifest, every seam between entries, and a rotating
  writer's live segment found by its link. Two answers kept apart:
  `consistent` (everything present verifies and agrees with the manifest) and
  `complete` (also nothing missing, from a GENESIS) — a segment deleted under
  retention makes a set incomplete, never inconsistent. The manifest is named
  by the SHA-256 of the bytes read.

- **`AuditReader.container_check()`** (U21) and its result `ContainerCheck`
  (`well_formed`, `malformed`, `bytes_parsed`, `bytes_total`,
  `body_digest_mismatches`): the second half of question one — is the
  container well-formed, and does every body match its header's digest —
  as a call of its own. Until now it was reachable only by building a
  report. `verify()` reads headers alone and cannot see a swapped body;
  this can. Computed once per reader. The report's `container` section is
  now this object, so the reader and the report cannot disagree; the
  report's output is unchanged.

- **Every chain violation carries a code** (U24): `VerifyResult.violation_codes`,
  parallel to `violations` (same order, one per violation), and
  `Diagnosis.code` for `record_violation`. Ten codes, listed in
  `docs/INTEGRATION-SURFACE.md` and `palimpsests.audit.pala.incremental.VIOLATION_CODES`;
  an open vocabulary. Branch on the code — the reason beside it is a
  sentence and may change. The reader now recognises a missing prefix by its
  code, not by matching the sentence.
- The verification report (`pala-verification-report/1`) does not carry the
  codes: its schema closes the `chain` object, so they arrive with `/2`.

- **An `empty_container` diagnosis** (U26) for a container with no records.
  The verdict is unchanged — §7.1 holds vacuously on zero records — but the
  diagnosis says the check passed because there was nothing to check, not
  because a log was found intact. Carried by `pala-verification-report/1`
  as any other pattern; the report still validates against its schema.

- **`AuditReader.record_fields_at(index)` and `RecordFields`** (U29): a
  record's `kind`, `source` and `outcome`, with their names, read in place —
  the values `record_at(index)` gives, without decoding the record or keeping
  anything. For consumers that filter by kind, evidence mark or tool outcome.

- **`RecordFields.detail`** (U30): the first `EVT_DETAIL` of an EVENT or
  SAFETY body, read in place by `decode_record`'s rule — any length, so an
  empty one is `""`; UTF-8 with replacement. For a search over `detail`
  without decoding every record.
- **`AuditReader.record_bytes_at(index)` and `RecordBytes`** (U31): the
  record as the file holds it — its offset, its header (fixed part and
  TLVs) and its body, ciphertext included. `Header.decode` keeps every field
  and TLV, so an accepted header re-encodes to these bytes; for a header it
  rejects, and for every body, the stored bytes are the only view.
- **`header_tlv_spans_at(index)` and `body_tlv_spans_at(index)`** (U31):
  where each TLV sits, as `(type, value_offset, length)` from the record's
  start. `None` exactly where `header_at` is `None` (an unknown version's TLV
  area is opaque, C-4) and where `record_at(index).body_tlvs` is `None` (an
  encrypted, empty or malformed body). Requested by Auditor for its hex view.

### Changed

- The OpenCode README's status section reflects run 3: successful results
  arrive through the same path as failed ones; without the serve key nothing
  is recorded and nothing says so.

- **The SCITT statement verifier refuses what it used to let through.**
  From the first reading of statement construction v3 by someone outside the
  project (bridge run B4): a protected header must carry exactly labels 1, 3,
  4 and 15, and a key repeated in the protected header or in the payload is
  refused; `StatementCheck.payload_encoding` reports whether the payload is
  deterministically encoded, apart from the verdict on its values. A
  statement this package builds is unaffected. The consistency-proof
  companion vectors now publish their record hashes.

- **`verify()` decodes nothing on a cold reader** (U28). On an agent's log
  every tool result references its call, so the referential pass decoded —
  and kept in the sparse cache — the whole chain: measured by Auditor at
  32.5 s and 2.47 GB on a million records. References are now read in place
  (the reference, the target's header hash and its kind). On 200,000 records
  of tool loops: 5.8 s / 513 MB before, 1.7 s / 97 MB after. The advisories
  are the same as the decoded path's, which a reader whose chain is already
  decoded still takes; a differential test holds the two together.

### Fixed

- **Surface checker: a report is never overwritten.** The report's file name
  was the date alone, so a second run the same day — one probe, or another
  machine — replaced the first. A second report the same day is now
  `surfaces-DATE-2.md`, then `-3`; `scripts/build_compatibility.py` reads
  them and lists the later run first.
- **The report's `Machine:` line names the commit that was run.** An
  editable install of unreleased `main` reports the last released version
  in its metadata, so the 2026-11-07 report reads "palimpsests 0.13.1" for a
  run of `main`; the line now adds `(git <sha>)` in a checkout.

- **Surface checker: the verdict counts the records with the expected
  source.** It demanded that *every* record carry it, which the OpenCode
  probe could never meet: its stub serve is also the model provider and
  records its own wire-parsed call (source 0). Other sources are now listed
  in the Detail as not judged. No record with the expected mark is still red.
- **Surface checker on Windows: client probes get their own home through
  `USERPROFILE` as well as `HOME`.** With `HOME` alone, OpenCode and Claude
  Code read the user's real configuration — a false red for Claude Code.
  The `claude-code` probe is SKIP on Windows until the client can be given a
  temporary home without failing to start a turn; the checker does not write
  into the user's real settings. Found in the 2026-11-02 surface check.

- **An empty file checked against an anchor is diagnosed as a missing log.**
  The `empty_container` diagnosis (new in this release) took precedence even
  when an anchor named a head, so the report said `violation` while its
  sentence said the check passed because there was nothing to check. An
  anchor proves a log was written; an empty file in its place is now
  `replaced_or_rolled_back`, with a sentence saying the log is not here.
  Without an anchor, an empty file is `empty_container`, as before.

- **The report's existence note says what was checked.** Without a WITNESS
  record in the chain it read "tier A: none available" — a limit of a tier
  the report never reads; a tier-A head can be registered and receipted. It
  now reads "no WITNESS record in this chain; receipts held outside the chain
  (for example SCITT) are not consulted by this report". The note is a
  sentence, not a contract field; the report format is unchanged. Raised by
  Auditor.

### Documentation

- `docs/INTEROP-SCITT.md`: statement construction v3 — what it adds, the
  bridge run B3 that reproduced it, and what two v3 statements and one
  consistency proof establish without the chain: a relation between the
  two roots, not that a head belongs to its root's tree.
- `docs/CONSUMER-SURFACE.md`: the U track is complete except the writer's
  contract (U27); clarification C-8 recorded as decided — the vacuous answer
  stands, its meaning stated.
- The site's integrations page states what the real-traffic runs measured,
  per adapter, and what 0.13.1 changed for each.

- Verification and run records: bridge run B4 — construction v3 read and
  reproduced by a reader outside the project (`INDEPENDENT-VERIFICATION.md`
  §7); OpenCode on real traffic, run 3; surface checks of 2026-11-02,
  2026-11-07 (Windows) and 2026-11-08 (Linux, `claude-code`).
- Interop records: readings of Decision Provenance Standard extensions
  (`docs/interop/dps-reading-*`).
- A note on palimpsests.dev: protecting an audit log from being rewritten
  from scratch.

- **Clarification C-8**: a container with no records — the vacuous answer
  stands, and what it means is stated. Whether an empty container should
  carry a stronger verdict belongs to an implementation's report format,
  not to the frozen core.

## [0.13.1] — 2026-10-30

**Security release.** `palimpsests serve` ran without authentication in
0.13.0 when started as the documentation described — upgrade if you used it.
The PALA-1 core is unchanged (frozen at v1.0); the inference profile is
unchanged (r6). 0.13.1 is cut from `main`, so it also carries the
additive changes merged since 0.13.0: the reading surface importable
from one module, and the surface checker's Windows fixes.

### Security

- **`palimpsests serve` takes the API key.** In 0.13.0 the subcommand had no
  `--api-key` and ignored `PALIMPSESTS_SERVE_API_KEY`, so a serve started as
  `docs/USAGE.md` described ran **without authentication**; only the separate
  `palimpsests-serve` script enforced a key. Found in the 0.14 real-traffic
  runs. Both entry points now start through one function and take the key the
  same way (option or variable); a keyless serve bound beyond localhost is
  warned about on stderr. If you ran `palimpsests serve` with the variable set
  on a reachable address, it was open: restart it on 0.13.1.

### Added

- **One place to import the reading surface from** (U19): `palimpsests.audit.reader`
  now also exports `VerifyResult`, `Header`, `Advisory`, `AdvisoryItem`,
  `boot_statistics` and `step_catalog` with their result types, the core
  numbers (`RT_*`, `TIER_*`, `TIME_*`, `FORMAT_VERSION`), the inference
  profile's (`KIND_*`, `OUTCOME_*`, `SOURCE_*`, `DISP_*`), and the sentinels
  `NO_SPAN` and `NO_PREDECESSOR`. Every name keeps its home module too.
- **`palimpsests.audit.profiles.inference`** — the inference profile's
  allocations, which used to live in the writer; the writer re-exports all
  of them, so existing imports keep working.
- **A contract test for the reading surface** (U20,
  `tests/test_consumer_surface.py`): the exported names, the frozen numbers
  of the core and the profile, the result types' fields, the reader's
  methods, and the diagnosis, advisory and name vocabularies checked
  against `docs/INTEGRATION-SURFACE.md`.

### Changed

- **SCITT statement construction v3 is no longer experimental**: bridge run
  B3 reproduced it independently. The bridge's Python functions stay
  experimental until they belong to a channel.
- **The surface checker has a fourth state, 🟠 ERROR**: the checker
  failed after the client had started, so the surface is unchecked. It
  used to be reported RED — a change in the surface — which it is not.
  ERROR fails the run like RED (exit 1); `docs/SURFACE-CHECKER.md` §4a
  says what to do with it.
- **The LiteLLM probe passes `tools`**, as an application does. LiteLLM
  imports the `mcp` package for any request with tools and does not
  install it; the probe is SKIP with that sentence when it is missing, and
  the LiteLLM README says to install it.

### Fixed

- **The SCITT statement verifier refuses an inverted range**
  (`first_seq > last_seq`), as the builder already did (bridge run B3, F4).
- **A refused hook names its event, tool and call id** in the serve's log —
  metadata only, never the tool's input — so an `empty bearer` refusal can
  be traced to the call it belongs to.
- **The MCP proxy starts `npx` and `uvx` servers on Windows.** It started
  the server by bare name, and on Windows those launchers are `.cmd`
  shims that `subprocess` can start only by full path — `npx …` failed
  while `where npx` found it. The command is now resolved the way a shell
  resolves it; one that is not on `PATH` stops the proxy with one line on
  stderr and exit code 127.
- **The surface checker on Windows**: npm-installed clients (OpenCode,
  Claude Code) are launched by full path, for the same reason; a client
  that cannot be launched, or a Python without the `[serve]` extra, is
  SKIP rather than RED; the report file is written before anything is
  printed, and printing no longer fails on a console without the status
  marks.

### Documentation

- `consistency-proof.md`: the equal-size and zero-size cases are pre-checks
  before RFC 9162 §2.1.4.2, outside its input domain (B3, F1).
- The v3 verification task states what two statements and a proof do not
  establish about heads (B3, F3), the range rule, and the contamination
  boundary as a rule rather than a list.
- The Codex hooks are trusted at startup on 0.164, and Codex asks for a
  sandbox on Windows — both in `integrations/agent-hooks/README.md`.

## [0.13.0] — 2026-10-19

**Additive for the wire — the PALA-1 core is unchanged (frozen at v1.0).**
No envelope byte changes; the core `test-vectors.json` is byte-identical
to 0.12.0. The inference profile gains one additive revision (r6) with
regenerated companion vectors, and the published prefix-consistency
vectors are pinned to the r5 prefix and byte-identical too. Four things
happen in this release. A chain can now say why its prefix is gone. The
audit stores hold up under concurrent processes — a release-blocking set
of defects found by an outside review. A tool result says what its
recorder could actually see. And two more families of clients report
their tool loops onto the chain: coding agents through their hooks, and
any framework instrumented with OpenTelemetry.

**Behaviour changes, listed under *Changed*:** a second `serve` on one
config directory now refuses to start; tool results at blind vantages now
record outcome 4 instead of 0; rotated segments open with a continuation
record that the thresholds count. **The `[serve]` extra gains one
dependency**, `opentelemetry-proto` (it pulls only `protobuf`); the base
package gains none.

### Security

- **Two processes could fork an audit chain, and a serve could run
  without its record** (#283, #291). Both stores were guarded by a thread
  lock only. Four processes appending to one operations log produced a
  chain `audit verify` reported as broken in 5 runs of 5 — no attack, just
  concurrency. The operations log now takes a cross-process lock per
  append (several processes may write it; the chain stays linear); an
  append waits for that lock rather than failing, and says every 30 s who
  holds it. `close()` no longer rolls the anchor back. A PALA-1 chain has
  one writer across processes; a second is refused with the holder's pid,
  and the lock is taken before a torn tail is truncated. `default_audit()`
  used to swallow every failure and serve unaudited — silently in
  `palimpsests-serve`; a serve whose chain cannot be opened now does not
  start, and says why.
- **Credentials are scrubbed before they are chained** (#283), in the
  operations log's error text and in `EVT_DETAIL`: clipping alone kept
  any token in the first 200 characters, in a field that can never be
  rewritten. A floor, not a guarantee.
- **The managed `llama-server` (level 2) requires a per-launch key**
  (#283), passed through its environment, never its command line (where
  any local user could read it); enforcement is checked after start-up.
  The port-selection race is still open — SECURITY.md says so.
- A keychain audit key of the wrong size is refused (#283).

### Added

- **Inference profile r6** (#285): `EVENT` kind 11 `SEGMENT_CONTINUATION`
  with tags 0x0012–0x0015, and `EVT_OUTCOME` 4 `unobserved` — a return
  whose failure the recording vantage could not observe.
- **Every cut declares itself** (#286): a rotating writer opens each new
  segment with a continuation record carrying the predecessor head, the
  segment ordinal, the retention floor (`RotationPolicy.retention_s`) and
  the derived root of every earlier record. The cut is atomic and
  crash-safe; an unfinished cut is folded back on resume.
- **The reader explains a missing prefix** (#289): `declared_continuation`
  and `continuation_contradicts_manifest` diagnoses, five §3.2 advisory
  checks — including the declared root recomputed from the records — and
  `outcome` / `outcome_name` on decoded tool results.
- **`Verification.manifest`** (#296): when a diagnosis rests on the
  segments manifest beside the file, the reader names that file, the
  status it decided (`matches` / `contradicts` / `declared_only`) and the
  SHA-256 of the bytes it read — one read, hashed and parsed from the same
  buffer.
- **A `not_a_container` diagnosis** (#297) for a file whose first byte is
  not the record magic; such a file used to be diagnosed as a truncated
  tail — a false sentence in a published verdict.
- **Sparse record access** (#294): `record_count`, `record_at(index)`,
  `record_by_seq(seq)` and `header_at(index)` decode only the record asked
  for. One record used to cost a full decode — 16.9 s and 1.9 GB at a
  million records.
- **Codex** (#293): `POST /v1/pala/hooks/codex` and a one-file command-hook
  forwarder (`integrations/agent-hooks/palimpsests_hook.py`). Codex has no
  failure hook, so its results are recorded `unobserved`; the README says
  first that an untrusted Codex hook is skipped silently.
- **OpenTelemetry GenAI traces** (#299, #300): `POST /v1/traces`, OTLP/HTTP
  in JSON or protobuf, optionally gzip. Each `execute_tool` span becomes
  one reported call/result pair — `error` when the span's status is
  `ERROR`, `ok` otherwise — with the declared conventions version in the
  call's detail and digests over canonical JSON; the rest of the trace is
  not kept. Tested against a real framework's export (pydantic-ai 2.57.0
  through the stock exporter 1.45.1, kept as a fixture) and watched by a
  new `otel` probe in the surface checker.
- **SCITT statement construction v3** (#292): the derived root over
  records `0..last_seq` in payload key 5, under its own content type, so
  two registered statements of one chain can be connected by a
  consistency proof without the chain. v2 is unchanged and byte-identical;
  `verify_statement` reads both and calls a root `recomputed` only when it
  recomputed it. **Experimental** until an independent reproduction of v3
  is recorded.
- **The derived chain root, kept incrementally** (#281, #282):
  `MerkleFrontier`, `PalaWriter.chain_root()`, the frontier recorded per
  closed segment; `chain_root()` dropped from ~175 MiB to O(log n) memory
  at a million records. Resume stays as fast as 0.12 (the frontier of a
  whole chain is built on first use).
- `AuditReader.origin_state_at()` (#277).

### Changed

- **A second `palimpsests serve` on one config directory refuses to
  start** (#283), naming `PALIMPSESTS_CONFIG_DIR` as the way to run two.
  It used to start and fork the shared chain.
- **Tool results at blind vantages record outcome 4, `unobserved`** (#290):
  the serve's wire path, the LiteLLM callback, a reported result that
  states no outcome, and `NativeSession.append_tool_result` (which gains
  `outcome=` for a caller that knows). Vantages that see failure — the
  Claude Code hooks, MCP's `isError`, OpenTelemetry's span status — keep
  0/1. `ok` still means a return, never a success.
- **Rotation thresholds count the continuation record** (#286), so a
  segment holds it and at least one record more; `rotate()` still
  returns the closed segment's head.
- **What a value means is held to the 1.0 standard from this release**
  (#298): one meaning per `None`, numbers that never change meaning,
  open vocabularies (all current members listed), machine fields versus
  sentences. Written in `docs/INTEGRATION-SURFACE.md`; the plan to the 1.0
  contract is `docs/CONSUMER-SURFACE.md`.

### Fixed

- **A tool result could bind to another route's call** (#299). The serve's
  routes write to one chain concurrently, and a tool call's seq was read
  *after* writing it, as `writer.seq - 1` — another route's record could
  land in between, and the result would then reference a record that was
  not its call. The same pattern made an escalation's `INCIDENT_CANDIDATE`
  able to reference the wrong refusal. The seq is now taken under the lock
  that wrote the record.
- After old segments were deleted, a resumed writer could give a new
  segment the name of a deleted one (#286).
- `shredded_targets()` and the origin methods no longer decode the whole
  chain (#295): at a million records the first origin question takes
  2.7 s and each after it under a millisecond, against 20.6 s and 1.99 GB
  peak before.
- The reader's report after `verify()` is ~24 % faster at 200 000
  records — one recovery probe per boot instead of one per event (#277).
- **The PyPI page's links work** (#301): 44 of the README's 62 links were
  relative and dead where PyPI renders it. The project URLs now lead to
  [palimpsests.dev](https://palimpsests.dev) and its PALA-1 page.

### Documentation

- `docs/ROADMAP.md` revised for 0.13: where the project stands, 0.14, and
  the agreed path to 1.0 (#302).
- `docs/RETENTION.md` describes the cut declared in the chain; the
  ISO/IEC 24970 row for deletion recorded in the surviving chain reads
  `Merged (main, for v0.13)` and becomes `Shipped (v0.13)` with this
  release (#290).

## [0.12.0] — 2026-09-29

**Additive for the wire — the PALA-1 core is unchanged (frozen at v1.0).**
No envelope byte changes, no `format_version` bump; the core
`test-vectors.json` is byte-identical to 0.11.0. The inference profile
gains two additive revisions (r4, r5), each with regenerated companion
vectors. Four things happen in this release. The reader's cost
regression from 0.11 is closed and measured on hardware. A security
defect in the PKCS#11 anchor source is fixed. The chain starts to see
tool loops that run outside the serve, and says plainly how much it
sees. And a prefix of a chain can now be proven a prefix without
shipping the chain.

This release contains **two breaking API changes** and **one behaviour
change**, all listed under *Changed*. Under 0.x that makes it a minor
release.

### Security

- **A PKCS#11 anchor read without a PIN could answer with a head planted
  by any host process** (#260). `Pkcs11AnchorStore` did not set
  `CKA_PRIVATE`, so the token's default applied (`True` on SoftHSM),
  and an unauthenticated session could not see the genuine anchor: the
  reader reported *absent* while the anchor sat on the token. Worse,
  PKCS#11 lets any process open a read-write public session without a
  PIN and create a public object under the same label, which the
  unauthenticated read then returned as the answer. Measured on
  SoftHSM 2.6.1 and reproduced independently before the fix. Now:
  `Pkcs11Anchor.current_head()` refuses without a PIN; the store writes
  the object private explicitly; a reader with the PIN that finds more
  than one object still raises — that error is the evidence of a
  planted decoy and is deliberately not filtered away; and the store
  refuses, destroying nothing, when a decoy is already present, instead
  of erasing it on the next write. ADR-0004 carries an amendment: the
  tier-B mechanism is *a private object, read through an authenticated
  session*. Found while integrating 0.11.0 into Auditor.

### Fixed — the reader's cost (U14)

- **`AuditReader.verify()` is bounded** (#224, #225, #226, #227). 0.11
  shipped a named regression: `verify()` decoded every record to
  resolve the few that reference others, and on a million-record chain
  that ended in SIGKILL. Now one header pass yields the verdict and the
  advisory together; the referential pass decodes only the records that
  reference something and the records they name; headers live in three
  offset arrays instead of a copied `bytes` each; and the decode cache
  is filled under a lock, so concurrent first use decodes once, not
  once per thread. Every answer is byte-identical to 0.11's.
- **Measured on hardware** (#262): Intel Core Ultra 9 185H, Windows 11,
  `v0.11.0` against this release on one machine. At 1 000 000 records,
  resident memory after `verify()` 4767 → 569 MB, Python-heap peak
  1690 → 146 MB, `verify()` 102–107 → 43–46 s. A maintainer run, in
  Windows working set; `results/u14-verify-bounded.md` says which
  figures to quote and why.
- **`pala selftest` prints a characteristic line** (#231) — records/s
  and the reader's Python-heap cost per record over a 20 000-record
  synthetic chain, with a tripwire at 512 bytes per record, so the next
  regression of this class fails the selftest instead of reaching a
  user.

### Fixed — other

- **A PKCS#11 link in an anchor chain no longer takes the whole chain
  down** (#260). `Pkcs11Unavailable` escaped `ChainedAnchorSource` when
  the `[pkcs11]` extra was missing, leaving every other source
  unconsulted; on the read path it is now that link's error, and the
  chain continues.
- **`palimpsests-serve` checks its audit log before binding the port**
  (#248). Without SQLCipher the endpoint used to start, announce itself,
  and then fail inside every `GET /v1/models`. It now prints the reason
  and both remedies and exits 1.
- **An unreachable engine is a 503, not a 500** (#250), in the OpenAI
  error shape: `engine_unavailable`, `model_not_found` (404), or
  `engine_error` (502).
- **A cancellation carries its call's source** (#250). The `cancelled`
  result written at shutdown for a client-reported call was unmarked, so
  one pair could carry two provenances.
- **The suite passes with the encryption extra installed** (#249). Ten
  tests tampered with the audit database through plain `sqlite3` and
  failed on exactly the installs `[encryption]` exists for.
- **The fixture generator writes nothing it cannot finish** (#263).
- Four broken relative links in the SCITT run records (#246).

### Added — tool loops the serve cannot see (WS-INT)

- **`TOOLS_OFFERED_NO_CALL`** (kind 10, profile r4; #211, #213): a turn
  where tools were offered and no structured call came back is recorded
  as exactly that. The boundary of what the serve observes is on the
  chain rather than silent.
- **`POST /v1/pala/events`** and **`EVT_SOURCE`** (profile r5; #214,
  #215): a client whose model runs its tool loop in text can report the
  calls and results it executed. They land as kinds 8/9 marked
  `reported-by-client`, forever distinguishable from events the serve
  parsed off its own wire. The chain proves the report and when — not
  that a tool ran. `DecodedRecord` exposes `source` and `source_name`
  (#229).
- **Three reporting integrations** (#216, #234): an OpenCode plugin, a
  LiteLLM callback, and an MCP stdio proxy, each dependency-free, each
  never blocking the client, each with a README saying what a reported
  record does and does not prove. See *Known limits*.
- **`probe-hooks.js`** (#248) — a no-op OpenCode plugin that records
  which callbacks actually fire on a given version.

### Added — proofs

- **Prefix-consistency proofs** (#228, #230): RFC 6962 / 9162
  consistency proofs over a chain's record hashes, and
  `pala consistency` / `pala consistency-verify`. Eleven published proof
  vectors with negative cases beside them; the suite checks the
  construction against the RFC 6962 algorithm for every pair of sizes
  up to 70 records.
  An archive can show that the chain it holds is a prefix of a later
  one without handing over the later one.

### Added — tooling

- **`palimpsests --version`** (#239) — package, frozen core spec, and
  the profile revision read from the packaged vectors rather than
  written as a constant.
- **`scripts/check_surfaces.py`** (#254, #258) — a weekly check that the
  clients we integrate with still deliver what the adapters rely on,
  GREEN / RED / SKIP, with RED reserved for a surface that changed and
  SKIP for a machine that could not reach it. `docs/SURFACE-CHECKER.md`.
- **`scripts/check_links.py`** (#239), now run by CI (#259).
- **The reader benchmark measures memory on Windows** (#255).
- **`scripts/distribution_metrics.py`** and a dated baseline (#235).

### Added — documentation and standards

- **PALA-1 submitted to the IETF as an Internet-Draft** (#212).
  `draft-sparysh-pala-audit-00`, uploaded 2026-09-02, posted
  2026-09-03, expires 2027-03-07:
  <https://datatracker.ietf.org/doc/draft-sparysh-pala-audit/>. An
  **individual submission** — not an IETF standard and not a
  working-group document; no one has reviewed or approved it. It
  presents the frozen v1.0 format as it is; `PALA-1.md` remains the
  normative source and `test-vectors.json` the interoperability
  artefact. It passed the datatracker's idnits check with no nits.
- **`docs/START-HERE.md`** (#233) — the plain-words entry point.
- **`docs/USAGE.md` brought up to what ships** (#251); it had described
  the v0.3 state.
- ISO/IEC 24970 bounded-storage mapping (#217); a retention-continuation
  profile design, for review, no code (#219); AAC interoperability
  run 1 (#223); a LiteLLM docs page and its submission recipe (#252,
  #253).

### Added — evidence on the record

- **Two OpenCode traffic runs** (#247, #258). The second produced the
  first reported-by-client pair on a chain, and showed the serve's
  requests identical to direct model requests.
- **U14 on hardware** (#262), above.
- **Serialization-cost measurement** (#238, #239), in `results/`, with
  who measured and who compiled stated separately.

### Changed

- **Breaking:** `AuditReader.acknowledged_candidates()` returns
  `dict[candidate_seq, ack_seq]` instead of a `set` (#236). Membership
  and iteration still work; set algebra on the old return value does
  not.
- **Breaking:** `Pkcs11Anchor.current_head()` raises `AnchorSourceError`
  when constructed without a PIN (#260). It used to return `None` or a
  planted head; see *Security*.
- **Behaviour:** `build_report(reader=…, anchor_source=…)` raises
  `ValueError` (#261). The `anchor_source` used to be dropped silently.
- **CI** (#259): the suite also runs with the encryption extra; the
  clean-room job starts the serve and requires a clean 503 from an
  engine that is not there; relative Markdown links are checked.

### Known limits

- **OpenCode is not a "works with".** On 1.18.31 the plugin's call
  arrives through `tool.execute.before` and its result through the
  `message.part.updated` fallback; `tool.execute.after` does not fire.
  The fallback is proven for one failed call only. See the plugin README.
- **LiteLLM and MCP** are tested against a live serve, not yet on real
  traffic.
- **`build_report(reader=)` is slower than in 0.11** — cost moved out
  of `verify()` rather than cost that grew; verify and report together
  are faster. Folding the structural views into `verify()`'s single
  pass is scheduled.
- The hardware numbers are a maintainer's run, not an independent one.

## [0.11.0] — 2026-09-02

**Additive only — the PALA-1 wire format is unchanged (frozen at v1.0).**
No envelope byte changes, no `format_version` bump; the core
`test-vectors.json` is byte-identical to 0.10.0. Three things happen in
this release. First, the trail stops ending at the device: a chain head
can be exported as a COSE Signed Statement, registered with a
transparency service, and the receipt verified — with the construction
independently reproduced twice and one registration on the public
record. Second, the writer grows its production duty cycle: key-driven
container rotation with a policy for months-long chains, a PKCS#11
anchor store for tier B, bearer auth and real token usage on `serve`,
and a `pala report` attestation document. Third, this release says
plainly what its own verifier costs: `AuditReader.verify()` does more
work than in 0.10.0 on large chains, and that regression is named in
*Changed* below rather than rounded off.

### Added — the transparency path (SCITT bridge)

- **`palimpsests.audit.pala.scitt`** (#176): one COSE_Sign1 Signed
  Statement per published head — attached CBOR payload `{head,
  first_seq, last_seq, "pala-1/v1.0"}`, EdDSA or ES256, built from and
  verified against the referenced standards. Ships with a published
  statement vector and a measured D2.8 comparison of chain hashing
  versus per-record signing. The bridge exports and verifies
  *statements*; receipts follow the service's own protocol — a stated
  boundary, so trust in a service is never silently laundered into
  trust in the format.
- **A verification task anyone can run** (#177): the statement
  construction published as an executable task in `docs/interop/`, with
  the contamination boundary stated — the same discipline the wire
  format's five runs used.
- **Bridge runs B1 and B2 on the record** (#191, #193): the statement
  reproduced byte-for-byte from the RFCs alone, twice, under a stated
  contamination boundary — each run with its own CBOR and Ed25519
  implementation. B1 found a conformance defect (below, *Fixed*); B2
  verified the corrected construction 61/61 and re-derived the `kid`
  thumbprint independently.
- **Statement vector v2 with byte-stability expectations** (#192, #194):
  the reissued vector (331 bytes, EdDSA under the RFC 8032 test key)
  now carries six byte-stability modes and seven tamper expectations,
  including Ed25519 signature non-uniqueness (S+L) pinned by an
  executable test against the exact scalar B2 computed.
- **Registration run 1** (#195): a statement over the #189 operator
  chain head registered with the scitt-community SCITT API emulator,
  receipt verified by the emulator's own verifier **and offline from
  the published artifacts alone**. Scope stated in the run record:
  operator ourselves on localhost, single-use ephemeral key, the
  emulator's own pre-RFC receipt structure. Finding R1-F1: the emulator
  expects the draft-era CWT-Claims header label where RFC 9597
  registered a different one; the statement was not bent to match — the
  emulator received a one-line disclosed patch, and the matter goes
  upstream.
- **`docs/INTEROP-SCITT.md`** (#195): what a verified receipt proves —
  existence-in-time of a head under a named service — and what it does
  not (content, consistency, completeness, endorsement, growth past the
  registered head); the verified/reported split; claim templates
  verbatim, with the words not to use.

### Added — the production duty cycle

- **Container rotation** (#178): `PalaWriter` can cut the container at a
  record boundary into one verifiable chain across files — the cut is a
  chain fact, not a filesystem accident.
- **`RotationPolicy`** (#183): size/record-count triggers with deferral,
  manifest stitching and resume — a chain that lives for months without
  manual surgery. `docs/RETENTION.md` gains the trigger arithmetic for a
  six-month retention duty.
- **PKCS#11 anchor store** (#179, #180): `anchors_pkcs11` behind a
  `[pkcs11]` extra, exercised in CI against SoftHSM2 (ADR-0004), with
  the trust boundary written into `SECURITY.md` and the anchor
  catalogue. The tier-B *claim* language stays honest: SoftHSM proves
  the code path; a hardware-token run is a separate, later record.
- **`serve` hardening for real clients** (#181, #182): opt-in bearer
  auth with an OpenCode config printer, and `usage` now carries the
  engine's reported token counters — zeros only where the engine
  reports nothing, and they stay honest zeros.
- **`pala report`** (#187, #188): the attestation document as JSON and
  a self-contained HTML — the §7 answers, the safety section, external
  pins and digests in one artifact with a single schema owner.

### Added — reader surface for downstream tooling

Driven by the Auditor desktop shell's upstream queue; each is additive
on `DecodedRecord`/`AuditReader`:

- **`DecodedRecord.record_hash`** (#200) — a record's own hash without
  re-deriving the chain.
- **`AuditReader.unloaded_at()`** (#201) — distinguishes a model state
  never declared from one explicitly unloaded.
- **`DecodedRecord.detail`** (#202) — the `EVT_DETAIL` payload,
  surfaced. Found and stated along the way: `KEY_SHRED` carries its own
  `SHRED_DETAIL` TLV schema, distinct from `EVT_DETAIL`.
- **`OVERSIGHT_ACK` operator fields and `shredded_targets()`** (#203) —
  `operator_id`, `disposition`/`disposition_name`, and shred-target
  resolution mirroring `acknowledged_candidates()`.

### Changed — what `verify()` costs, said plainly (U14, phase 0)

- **`AuditReader.verify()` now does more work than in 0.10.0, and these
  notes say so rather than round it off.** With the referential
  advisories added this cycle, `verify()` decodes record bodies across
  the chain to resolve them; the §7.1 chain check itself remains
  header-only. Measured consequence, single environment: on a chain of
  about a million records on a 4 GiB host, the naive full path — open,
  verify, then build a report without passing the reader — was killed
  by the OOM killer where 0.10.0 completed. This is a known regression
  in that configuration. The rework is tracked as U14 with the fix
  scheduled; no version is promised here. The docstrings describe the
  current behaviour exactly (#204), and the full performance
  characterization will be published together with the fix, not before.
- **`build_report(..., reader=)` (#198) removes the second full decode,
  and only that.** Passing an already-open reader stops the report from
  opening and decoding the file again — on large chains the difference
  between finishing and OOM. It does **not** reduce the peak of the one
  reader you pass: `path.read_bytes()` and the body-digest pass still
  run unconditionally inside `build_report()`, as its docstring now
  states. Calling this parameter a performance fix would be an
  overclaim; it is an OOM fix for the duplicate-decode path.

### Fixed

- **`unacknowledged_candidates()` is hash-verified, not seq-only**
  (#199): an `OVERSIGHT_ACK` used to acknowledge whatever record
  currently sits at the referenced `seq`; it now acknowledges only the
  record whose hash it names. An acknowledgement of a record that was
  later replaced no longer counts as an acknowledgement.
- **SCITT statement conformance** (#192, found by bridge run B1): the
  protected header gained the `kid` parameter that Section 6 of
  RFC 9943 requires when neither `x5t` nor `x5chain` is present, plus
  the payload's content type; the CWT subject now carries the full
  chain head instead of a truncated one, because services index by it.
  The statement vector was reissued as v2; both versions and their
  digests remain on the record.
- **`serve` claims only what it observes** (#190): the banner and
  docstrings say *structured* tool loops are recorded, the text-mode
  visibility limit found by the #189 smoke run is documented instead of
  implied away (ADR-0005), and shutdown's cancel-before-close seam is
  covered so a pending call cannot slip out of the chain unrecorded.

### Measured

- **Serialization and integrity cost, independently** (#185): chain
  hashing versus per-record COSE signing, second run by a co-maintainer
  under a stated contamination boundary — the multipliers agree with
  the in-repo harness (45–61× write, 116–168× verify; native
  primitives, workstation upper bound). Reported as a measurement of
  two implementations, not a property of the format.
- **EU AI Act Article 12 recount against main** (#186): 24 of 27
  mapping rows Shipped, 3 Planned, each row pointing at code and tests
  on `main`.

### Documentation and maintenance

- **The verification walkthrough, finished against reality** (#205,
  superseding a parked draft): every command executed against `main`;
  the exit-code contract taught as it is (`0` needs a matching anchor;
  no anchor exits `2` on purpose; a single flipped bit exits `1`,
  demonstrated).
- Site: Gold assurance section, DOI, five wire-format implementations
  (#175).
- Dependency maintenance via the grouped dependabot lane (#196, #197).

## [0.10.0] — 2026-08-24

**Additive only — the PALA-1 wire format is unchanged (frozen at v1.0).** No
envelope byte changes and no `format_version` bump; `test-vectors.json` is
byte-identical. Two things change with this release. First, the value is
visible in one command: `palimpsests demo` writes and verifies an audited
agent turn with no model, no network and no configuration, and
`palimpsests serve` puts an OpenAI-compatible endpoint in front of the engine
whose tool loop is recorded as it runs. Second, the audit trail stops being
something only this package can read: the published vectors ship inside the
wheel, inclusion proofs and evidence bundles are assemblable, the
verification report has one schema owner and a machine-checkable JSON Schema,
and the consumer surface is declared with stability classes rather than
inferred from source.

### Added — developer experience

- **`palimpsests demo`** (#154): one command — an agent turn through the real
  level-3 stack, a PALA-1 chain written, and the production reader verifying
  it, narrated. Built on real seams only (`PalaWriter` → `NativeAudit` →
  `NativeSession` → `AuditReader`), so it is the seed of a future launcher
  rather than a throwaway script; the demo backend is labelled **inside the
  chain** (`injected:` detail), so even the demo artifact does not overstate
  itself.
- **OpenAI-compatible endpoint** (#155, #156): `POST /v1/chat/completions`
  (plain and SSE, standard `chat.completion.chunk` framing and `[DONE]`) and
  `GET /v1/models`, over `core.chat` — so it works at every engine level,
  L1/Ollama included. Ships behind a new `serve` extra (fastapi + uvicorn);
  the base install is unchanged and the module is import-safe without the
  extra. Started with `palimpsests serve` or the `palimpsests-serve` entry
  point. Scope is stated rather than implied: `usage` is reported as honest
  zeros until token accounting is engine-level work, and there is no auth
  because this is a localhost tool — a real gateway goes in front otherwise.
- **Function calling, with the loop on the record** (#159): `tools` are
  declared to the model in one stated convention (Hermes/Qwen
  `<tool_call>{json}</tool_call>`, with a bare-JSON fallback) and returned in
  canonical OpenAI shape (`tool_calls`, `finish_reason: "tool_calls"`,
  indexed SSE chunk); a malformed block stays in the text rather than being
  erased — the model's utterance is not this layer's to rewrite. **The
  recorder sits on the endpoint**, the dispatch boundary this process
  actually observes: handing calls to the client emits `TOOL_CALL`
  (arguments as a canonical digest), the client's posted results emit
  `TOOL_RESULT` hash-bound to their call, and shutdown cancels every pending
  call so the chain never shows a call without a fate. Consequence: the
  auditable tool loop works on **every** engine level, without waiting for
  session affinity. `serve` keeps its own cross-boot chain at
  `<config>/serve.pala`.
- **Engine auto-selection** (#158): `active_engine()` falls back to the best
  *installed* engine for the current run when the configured one is absent,
  and `palimpsests engine use auto` resolves and persists the **concrete**
  id. Two honesty properties, both tested: the fallback never persists, and
  an explicit installed choice is never second-guessed — the registry never
  stores the word "auto", so `engine list` always shows what will run.

### Added — the audit consumer surface

- **The published vectors ship in the wheel** (#160): both the envelope set
  and the profile companion, force-included at build time from
  `docs/specs/pala-1/` — one file in git (the source of truth, pinned by the
  regeneration gate), a build-time copy in the wheel. One canonical accessor,
  `vectors.load("core"|"inference")` over `importlib.resources` — never
  `__file__`, which breaks under zipimport and frozen builds, exactly where a
  self-check matters most. A sdist→wheel round-trip test pins the failure
  mode `twine check` cannot see.
- **`palimpsests pala selftest`** (#161): does this installed build reproduce
  the published expectations? Per-record hashes, chain heads and the verify
  blocks — plus an explicit `__version__`-vs-distribution-metadata check,
  because a vector run alone cannot catch that drift (the 0.8.0 defect). The
  output is paste-able into a bug report.
- **Merkle inclusion proofs** (#162): `inclusion_proof(reader, seq)` and
  `range_proofs(reader, lo, hi)`, taking the reader a consumer already holds
  and returning values. The coverage rule is stated once and needs no new
  TLV: a `MERKLE` record whose `MERKLE_LEAF_COUNT` is *N* covers the *N*
  records immediately preceding it. `None`, never an exception, for an
  unaggregated tail or an absent seq — "not yet aggregated" is not "not
  included", and a bundle must be able to say which.
- **`merkle_checkpoint`** (#163): the writing side, so real chains become
  provable rather than only fixtures. Windows tile by construction — each
  checkpoint aggregates everything since the previous one, that record's own
  hash included — which leaves exactly one unproven record: the final
  checkpoint, the honest tail.
- **`pala bundle`** (#164): the evidence bundle, format `pala-bundle/1` — one
  plain tar with the range's **exact source bytes**, per-seq proofs, the
  verdict at assembly time with anchor provenance and attempts, every time
  claim with its trust level **by name**, and a manifest digesting every
  member. Deterministic (same inputs → byte-identical bundle), derived and
  unsigned: the chain stays authoritative, and a damaged chain bundles too,
  with the verdict inside saying so. The acceptance test reproduces every
  claim in the bundle using spec-level operations only, without a line of the
  assembler module.
- **Time health** (#165): per-boot drift series with a least-squares slope in
  ppm — the clock-quality fingerprint — never crossing a boot boundary, and
  an UNSYNCED boot's drift computed and *labelled* rather than hidden. Plus a
  step catalog classifying `step`, `regression` (signed negative — the one an
  auditor cares about) and `slew`, where a run of sub-threshold corrections
  is one entry, not forty. The 128 ms threshold is ntpd's own step-vs-slew
  line, stated with its reason. Analytics, never verdict inputs.
- **Per-boot statistics** (#166): uptime by monotonic span, span open/closed
  counts with the open rate and median closed duration, and **anchor cadence
  as a first-class field** — `widest_anchor_gap_ns`, **edge gaps included**,
  because a record's "existed by" claim can never be narrower than the gap
  between the anchor writes bracketing it, and that bracket is widest exactly
  when nobody was looking. `None` where there are no anchors at all: an
  unbounded bracket must not read as a perfect one.
- **The verification-report model** (#167, #168): `build_report()` produces
  `pala-verification-report/1` — one schema owner for both this package's
  report and any downstream rendering. `checked_at` is isolated so two
  reports of one file differ by a single line; completeness that was never
  asked stays `None` and is never rendered as passed; the unacknowledged
  incident-candidate count is resolved through `EVT_REF_SEQ` and is the
  loudest number in the report. The verdict rule (`derive_verdict`) is
  exported and embedded in the model, so a renderer reads the field instead
  of re-deriving it. The report's own container walk attests a malformed
  container and checks every body against its header digest — a truncated
  file and a body swap under an intact header chain both now surface, where
  header-only verification is blind by design.
- **A machine-checkable report schema** (#168):
  `docs/specs/report/pala-verification-report-1.schema.json` (JSON Schema
  2020-12, `additionalProperties: false`, CC0), **shipped in the wheel** beside
  the vectors, and validated in CI against every built report — so two
  consumers stop drifting by hand-checked prose.

### Added — retention

- **`pala segment`** (#169): retention needs a knife that keeps the proof.
  `verify_headers(..., start_prev=...)` allows a **declared mid-chain start**,
  so the seam between segments is a checked hash link rather than a
  convention — a forged seed is a detected break, and without the parameter
  verifier behaviour is byte-identical to before. `segment_chain()` and the
  CLI cut fixed-size segments strictly at record boundaries with one
  deterministic `pala-segments/1` manifest. Three pinned properties: every
  segment verifies alone when seeded from the manifest; deleting the first
  segment's bytes leaves a tail that still proves it continues a specific,
  *named* history (so "predecessor deleted under retention" is
  distinguishable from "predecessor missing"); and concatenating all segments
  reproduces the source byte-for-byte.

### Changed

- **`AuditReader` is re-exported from `palimpsests.audit`** (#171). The 0.8
  note that it was reachable only at `palimpsests.audit.reader` no longer
  applies: the package root is the one import a consumer needs, matching how
  `docs/INTEGRATION-SURFACE.md` names channel 1.
- The consumer-facing reading surface is **declared public as of this
  release** (#168); the writer APIs remain experimental.

### Documentation

- **`docs/INTEGRATION-SURFACE.md`** (#168): the consumer contract — seven
  channels with declared stability classes, the copy-then-read rule for live
  files (a malformed tail on a live file is a record in flight, not
  tampering), the golden-test normalization rule, the size envelope stated
  rather than implied, and embedder practice. Its closing line is the
  contract's spirit: if a behaviour matters to a consumer and is not written
  there, it is not promised.
- **`docs/specs/pala-1/CRYPTO-AGILITY.md`** (#170): a non-normative design
  note (CC0) on what is fixed in v1 and why one suite *is* the security
  argument, where the change seams are (`format_version`, §7.6 coexistence,
  opaque witness receipts, TLV lengths that already frame wider digests),
  and what is deliberately not provided — with a table mapping every
  behavioural claim to the test that pins it. Where the note reasons rather
  than asserts, it says so.
- **`CLARIFICATIONS.md` C-6** (#171): `prev_hash` and `body_digest` at their
  frozen 32-byte offsets are **version-invariant** — precisely what lets an
  unknown-version record still chain. A stronger chain digest is framed
  alongside within the PALA-1 envelope, never substituted at the frozen
  offsets; substituting the link is a new envelope. Raised in review of #170;
  credited to Turak.
- **README restructured around trying it first** (#157): install-and-run at
  the top, compliance and architecture one link deep.

### External contributions

- **Cryptographic scope and agility** (#170) — 80 invariant tests plus the
  design note, contributed by Oleksii: known answers traced to the published
  vectors, chain links folded with `hashlib.sha256` directly so no fixture
  inherits the assumption it exists to test, and a hand-built
  `format_version = 2` record proving the coexistence claim end to end (it
  chains, it is reported as uninterpretable, it is hashed into the head, and
  it is not judged). Its review also produced C-6 above. No production-code
  change and no wire change.

### Notes

- Full suite at the release commit: **660 passed, 1 skipped**; coverage
  90.77 % statement / 84.48 % branch against the 90 % / 80 % Gold gates; ruff
  clean on both the current and the CI-pinned version; `reuse lint` clean;
  `test-vectors.json` untouched.

## [0.9.0] — 2026-08-20

**Additive only — the PALA-1 wire format is unchanged (frozen at v1.0).** No
envelope byte changes and no `format_version` bump; the profile kind/tag
spaces grow additively, and `test-vectors.json` is byte-identical. This
release ships the r3 tool-loop profile end to end (spec → vectors → writer →
session wiring → reader), the reading-side advisory channel for tool
references and span pairing, the standards-publication groundwork, and the
record of a fifth independent verification.

### Added (experimental) — the r3 tool loop

- **Profile r3** (#145): `EVENT` kinds `TOOL_CALL` (8) and `TOOL_RESULT` (9)
  with §3.1, `SAFETY` kind `GUARD_TOOL_LOOP_LIMIT` (104), tags
  `EVT_TOOL_NAME` / `EVT_PAYLOAD_DIGEST` / `EVT_OUTCOME`, `AGG_TOOL_CALLS`.
  Arguments and results enter the log only as digests; latency is the
  monotonic delta between a result and its hash-bound call.
- **Companion vectors extended to r3** (#146): four appended records
  exercising every allocation; r2 records byte-identical; the CI
  regeneration gate proves byte-for-byte reproduction.
- **Writer methods** (#147): `tool_call` / `tool_result` /
  `guard_tool_loop_limit` in the oversight-methods style (format validation
  only), plus `canonical_tool_args_digest` — profile open issue §6.4
  resolved (sorted-keys compact JSON, UTF-8, SHA-256; pre-canonical bytes
  digest as-is).
- **Session wiring** (#149): `note_tool_call` records dispatches,
  `append_tool_result` closes the hop (hash-bound, result digest),
  `fail_tool_call` covers error/timeout without feeding, `close()` ends
  pending dispatches as cancelled. `max_tool_hops` (default 64) guards the
  loop — the refusal is recorded (SAFETY 104) and `ToolLoopLimitError`
  raised **before** anything is fed; limit refusals feed the existing r2
  guard-escalation trigger.
- **Reader recognition and advisories** (#150): the r3 kinds resolve by
  name; `TOOL_RESULT` and the loop guard go through hash-bound reference
  resolution plus the r3-specific `tool_target_not_a_call` — advisory,
  never a violation.

### Added

- **Span-pairing advisories** (#150): `span_unclosed` (a `SPAN_START` with
  no `SPAN_END` — §3.1's crash evidence, surfaced) and `span_unopened`
  (a span referenced with no `SPAN_START`), header-only, never a verdict.
  The resolution of independent run #5's finding; see
  `docs/specs/pala-1/CLARIFICATIONS.md` C-1.
- **Header field map export** (#151): the fixed-header layout exported for
  byte-level rendering by reading tools, checked against encoded bytes.
- **CLI/export**: `pala export --from-seq/--to-seq` (#135),
  `palimpsests --version` (#136), `pala verify --json` with
  verdict/counts/first-violation (#138) — all three from external
  contributors.
- **Standards groundwork** (#139): `docs/specs/pala-1/REGISTRIES.md`
  (allocation index and registration procedure),
  `docs/specs/pala-1/ANCHOR-SOURCES.md` (anchor-source catalogue incl. the
  TEE-quote composition), and the `standards/` kramdown-rfc build pipeline
  with a CI render gate.
- **`CITATION.cff`** (#150) with the Zenodo DOI of the regulatory
  whitepaper as the preferred citation.

### Changed

- CI status contexts fan into a single required **`ci-complete`** check
  (#127), removing the class of stuck-"Expected" states.
- Vector-consuming tests derive expected counts from the self-describing
  fixture (#146), so additive profile revisions no longer break them.
- `time_trust` / `assurance_tier` values resolve to names in exports and
  reader output (#144).

### Fixed

- `__version__` drift: 0.8.0 shipped with the constant still reading
  `0.7.0` (found through the `--version` contribution, #136; fixed in
  #142). A smoke test now asserts `pyproject` and `__version__` agree.

### Documentation

- **`docs/specs/pala-1/CLARIFICATIONS.md`**: the post-freeze clarification
  log — C-1 span pairing (deliberately not a verdict check;
  operationalized as the advisories above), C-2…C-5 resolving run-5's
  logged ambiguities; implementation count corrected to five (three
  external).
- **Fifth independent verification run recorded** (#148): Perl 5, core
  modules only, AES-256-GCM implemented from FIPS-197/SP 800-38D and
  self-tested against NIST vectors; 140 checks, all §8 values reproduced.
- **`docs/AUDIT-ARCHITECTURE.md`** (#150): where the audit layer sits —
  the layer diagram, the audit boundary, below-the-TEE-line positioning.
- **`CONTRIBUTING.md`** gains the AI-assisted contributions section
  (#150): disclose the tooling, execute what you submit, DCO certifies
  human responsibility, same review bar.
- `GOVERNANCE.md` records the branch-protection measurement anchor;
  `docs/BADGE-STATUS.md` updated (#127).

### External contributions

This cycle merged work from four external contributors: the export range
flags, the CLI version flag, the JSON verify output and its edge-case
tests (#135–#138), the fifth independent verification (#148), and
dependency updates via Dependabot (#141). The `--version` contribution
also caught the shipped version-constant defect — the funnel working as
designed.

## [0.8.0] — 2026-08-11

**Additive only — the PALA-1 wire format is unchanged (frozen at v1.0).** No
envelope byte changes and no `format_version` bump; the profile kind/tag spaces
grow additively, and the `pala1-v1.0` freeze and `test-vectors.json` are
untouched. This release adds the r2 oversight loop (writer + reader sides), a
JSON export converter, the `AuditReader` public reading API, and retention
guidance.

### Added (experimental)

- **Incident / oversight emit paths (r2).** `PalaWriter.incident_candidate()`
  (`KIND_INCIDENT_CANDIDATE`, a never-shed *observation*, not a determination) and
  `PalaWriter.oversight_ack()` (`KIND_OVERSIGHT_ACK`, the oversight loop's closing
  record), the latter carrying a **pseudonymous `operator_id`** (`EVT_OPERATOR_ID`,
  16 bytes). Writer-level API only — no wire change, frozen vectors untouched.
  `KEY_SHRED` gains a documented crypto-erasure note (the erasure path is the key,
  not the record). (#117)
- **Referential-integrity advisories** in the reader — the verification side of the
  r2 loop, additive to the advisory channel. Header-only §7.1 verification is
  unchanged: by design it cannot see bodies, so these body-referencing checks live
  in the reader and feed the same `Advisory` surface. (#119)
- **`AuditReader` public API** — the reading-side facade: verify a whole file, then
  view its records, spans, boots, and origins; the advisory channel surfaces
  non-verdict signals (referential integrity, boot-scoped monotonic/clock drift).
  Import path as shipped: **`palimpsests.audit.reader.AuditReader`** (not re-exported
  at the `palimpsests.audit` top level). See `docs/audit/reader.md`.
- **`pala export jsonl`** — a deterministic JSONL converter (the `pala2json` tool
  the spec promises in §1.1). It is **derived, never authoritative**: JSON is
  outside the hashing contract, so the export is for inspection only and always
  re-verifiable against the binary it came from. `audit/export.py` +
  `palimpsests pala export` CLI. (#123)
- **Retention guidance (WS5).** `docs/RETENTION.md` — storage math from the measured
  per-kind footprint, archival/pruning at segment boundaries, and resume-cost
  guidance, wired into the ISO/IEC 24970 mapping. (#124)

### Notes

- **Audit emission overhead is indistinguishable from noise** — measured upper
  bound ~1.5 % tokens/s, best estimate ≈ 0 % (lifecycle-level emission against a
  ~10⁵× writer headroom). See `results/audit-overhead-footprint-v0.7.0.md`.

## [0.7.0] — 2026-08-09

**The format is the deliverable — and it is frozen.** PALA-1 ships at
v1.0: an append-only, hash-chained, selectively-disclosable audit wire
format whose freeze was *earned*, not declared — four independent
verifier implementations, two of them external and unaffiliated,
reproduce every published §8 value from the specification text and test
vectors alone; the freeze-candidate run passed blind on its verifier's
first execution; and the exercise is now permanently self-service
(`docs/specs/pala-1/verification-kit/`). The library emits the format
end-to-end: the writer records the inference profile with cross-boot
resume, and `palimpsests pala verify` answers the three questions from
the file alone. The audit subsystem's public API (`AuditReader`) follows
in v0.8 — the lean tag is deliberate: the format needed no more code to
be finished.

### Changed

- **PALA-1 specification frozen at v1.0** (`docs/specs/pala-1/`, core and
  both profiles together). The freeze gate: four independent
  implementations — two of them external and unaffiliated — reproduce
  every §8 value from the text and vectors alone; the freeze-candidate
  run (run #4) passed blind on its verifier's first execution, its
  findings were resolved as text clarifications with `test-vectors.json`
  byte-identical, and the implementer's alignment confirmation is on
  record (`INDEPENDENT-VERIFICATION.md` §5). Frozen means the wire no
  longer changes — a wire change is a new `format_version`; profile
  kind/tag spaces continue to grow additively without touching an
  envelope byte. The `[pala]` codec, writer and CLI remain experimental
  as APIs; the *format* they emit is now stable.

### Added (experimental)

- **PALA-1 verification kit** (`docs/specs/pala-1/verification-kit/`):
  self-service independent verification for anyone, on the same terms as
  the recorded runs — the boundary rules, the task, a sealed-input fetch
  script with digests pinned at the freeze, and the run-record template.
  Submitted runs are recorded in `INDEPENDENT-VERIFICATION.md` §5 and
  archived byte-exact under `independent-runs/`.
- **Writer cross-boot resume.** `PalaWriter.open_existing()` resumes an
  existing chain across process restarts: adopts the tail head and seq
  and requires `BOOT` as the first record (the cross-boot link, core
  §4.2). A torn trailing record left by a crash is truncated and the
  recovery is itself recorded (`RECOVERY_TRUNCATED_TAIL`, profile §3
  kind 7) right after `BOOT`; mid-stream damage is refused, not
  auto-repaired. A fresh `PalaWriter()` on a non-empty file now raises
  instead of silently corrupting the chain with a second GENESIS.
- **PALA-1 draft specification and codec.** A self-describing, byte-level
  audit record format (`docs/specs/pala-1/`, CC0-1.0) with a standalone
  reference implementation, a deterministic vector generator, and committed
  test vectors reproduced byte-for-byte in CI; plus a production codec
  (`palimpsests.audit.pala`) — header/TLV wire codec, RFC 6962 Merkle,
  and a three-question verifier, all stdlib-only, with AES-256-GCM record
  bodies behind a new `[pala]` extra. Added *alongside* the existing
  `AuditLog`; nothing is replaced. The spec is **Draft**: the field set is
  not yet frozen — no stability promise until spec v1.0.
- **`palimpsests pala verify <file> [--anchor HEX] [--json]`.** A
  header-only, key-free verifier for §2.4 file containers. It answers
  the three questions separately: consistency (chain links, sequence
  gaps, violated MUSTs, every body checked against the digest bound into
  its header — never opened), completeness (only against a
  caller-supplied anchor, reported as NOT CHECKED otherwise — never as
  passing), and witness coverage (reported, not verified — receipts
  follow the witness's own protocol). Exit codes carry the same 0/1/2/3
  contract as `palimpsests audit verify`, and a stale anchor is
  diagnosed as an unanchored tail, distinct from a replacement.
- **PALA-1 inference profile**
  (`docs/specs/pala-1/profiles/inference.md`, CC0-1.0) — the dogfooding
  contract for the Phase 3 writer: session spans, model/KV operation
  `EVENT` bodies (metadata-only, with the 200-byte detail clip carried
  over from the audit-row rule), guard refusals recorded as `SAFETY`,
  and serving-statistics `AGGREGATE` tags including `AGG_PREFILL_SAVED`,
  which turns the library's avoided-re-prefill value into an auditable
  time series. `MERKLE` is deferred until the profile defines a leaf
  source. The second profile: the format's width claim now rests on two,
  pending actual emission by the writer.

### Changed (experimental)

- **PALA-1 restructured into a profile-independent core plus a robotics
  profile.** Robotics-specific body semantics that sat in the core draft —
  the optical-flow `AGGREGATE` fields, frame/audio `MERKLE` leaves, the
  `eyes.tier1` role vocabulary, the 30 Hz framing — moved unchanged (same
  tag values, same units) to `docs/specs/pala-1/profiles/robotics.md`. The
  core now carries the envelope, chain, tiers, time, crypto and
  verification, a generic `AGGREGATE` frame (window + sample count are
  core; quantities are profile-allocated from 0x0003 upward; one chain
  follows one profile), and a new §3.4 defining profiles. The committed
  test vectors are unchanged byte-for-byte and now explicitly labeled as
  robotics-profile vectors; an inference profile (KV operations, model
  loads, token counts) is the planned 0.7 dogfooding target. Envelope,
  codec and verifier are untouched.

### Fixed (experimental)

- **Two PALA-1 exit-test defects, found by the independent-verification
  run** (protocol §5 record; run against `776aa15a`, findings cited in
  `docs/specs/pala-1/independent-runs/oleksandr/ambiguity-log.md`).
  (1) The 30 Merkle leaf digests and the index-7 audit path are now
  published in `test-vectors.json` (`merkle.leaves`, `merkle.proof`) —
  previously they existed only inside the reference generator, a file
  the exit test forbids reading, which made the Merkle axis of the §11
  test unpassable by construction: `merkle_tree_hash` could only be
  echoed from the record's own TLV. Record bytes and every published
  hash are unchanged; the fix was validated end-to-end with the run's
  own spec-only implementation (root recomputed from the published
  leaves, leaf-7 proof folded). (2) A first record that is not `GENESIS`
  is now uniformly a *violation*: §4.2 and the §7.1 pseudocode said
  *break* while §8 and the vectors said *violation* — and both the
  reference and the production verifier silently reported *both*.
  Prose, both implementations, and the demo (which now asserts
  `breaks = []` explicitly) agree.

## [0.6.0] — 2026-08-02

**The 0.5 measurement campaign is complete, and `kv_unified` ships
first-class.** This release closes the empirical half of level 3: all three
serving mechanisms — the Tool Loop, Shared Prefix, and KV Persistence — are
now measured on real hardware (Intel Arc iGPU / Vulkan) at two model sizes
(1.5B and 7B), each against a *tuned* `llama-server` baseline, in isolation
and in a composite run with all three enabled. The honest result reshapes
the positioning: **on speed the mechanisms reach parity with a tuned
server, not an edge over it.** The real differentiators are session density
under a shared prefix (an 8.2× crossing on a fixed KV budget), the ~3.5–4×
full-stack value of the mechanisms together on a multi-hop agent, and the
in-process, no-server, auditable deployment model. Full method, numbers,
and limits: `results/CONSOLIDATION-0.5.md` and `docs/POSITIONING.md`.

### Added

- **`kv_unified` as a first-class `LlamaCppBackend` parameter.** The unified
  KV pool (which lets a shared prefix be *shared* across sessions rather
  than copied, enabling the session-density result) is now a supported,
  tested constructor flag, defaulting to split (per-sequence) KV. Previously
  it was only reachable by a benchmark wrapper, so the density figure was
  "demonstrated in a benchmark, not a product property"; it is now a product
  property.
- **Prefix-holder release-ordering guard (`PrefixHolderInUseError`).** In
  unified-KV mode a prefix holder's cells are shared with the sessions
  seeded from it; releasing the holder while a consumer is still live
  perturbs that consumer's logits (measured — a partial shift the greedy
  chain hides). The scheduler now tracks each holder's live consumers and
  refuses an early release rather than corrupt them silently. The guard is
  enforced in code, with a CI test on the fake backend and a hardware
  isolation suite.
- **Composite benchmark harness** (`benchmarks/bench_composite.py`) — the
  incremental-cumulative rung driver that attributes the full-stack value to
  each mechanism and runs the all-mechanisms-enabled corruption gate.

### Fixed

- **Engine teardown order.** `NativeEngine.close()` released prefix holders
  while consumer sessions were still open — harmless under split KV, a
  corruption under unified KV. It now releases consumer sessions before
  their holders (the ordering the guard requires). The guard caught this
  latent bug before it shipped.

### Changed

- **Positioning reflects the measured campaign.** `docs/POSITIONING.md` now
  carries the measured results for all three mechanisms and the composite,
  with the honest framing throughout (mechanism ratio vs re-prefill kept
  separate from the parity result vs a tuned server; the full-stack number
  reported as the full stack, never a cherry-picked best; the integrated-GPU
  disclosure that flatters every prefill-saving mechanism). The shared-prefix
  density claim, previously held out pending the `kv_unified` product work,
  now enters as a measured product property.
- **Roadmap: sleep-time compute deprioritized.** The campaign showed the
  differentiation is audit/compliance and the deployment model, not raw
  speed, so sleep-time compute is no longer scheduled. The next direction is
  a verifiable audit format (a self-describing, byte-level format with test
  vectors and a reference verifier an independent party can implement
  without our code). See `docs/ROADMAP.md`.

### Notes

- No public runtime API changed; `kv_unified` is an additive, opt-in
  parameter. The version is a minor bump for the new capability.
- Standing gates unchanged: `state_set` gains a MAC before any disk-backed
  KV store ships, and a discrete-GPU run is owed before any speed ratio is
  presented as hardware-general.

## [0.5.0] — 2026-07-11

The audit log becomes **genuinely** tamper-evident. Prior versions
described it that way, but provided only encryption at rest and an
append-only API surface: anyone holding the key could open the database
and rewrite or delete rows leaving no trace. Encryption is
confidentiality, not integrity. This release closes the gap between the
claim and the code — and hardens the surrounding supply chain: a
reproducible SBOM and a signed GitHub Release, coverage-guided fuzzing of
the untrusted-input path, and a documented governance model and security
assurance case.

### Security (0.4.1 hardening, from the 2026-07 internal audit)

- **Per-database head anchors.** The keychain anchor entry is now scoped
  to the log's resolved path (`anchor_scope`). Previously the anchor was
  machine-global: two audit logs on one host overwrote each other's
  anchor, making an honest log verify as "replaced" — and burying a real
  alarm in false ones. Existing logs re-anchor under the scoped name on
  their first post-upgrade write; until then `verify()` reports
  `head_anchored=False` for them.
- **Anchor write failures are counted, not swallowed.** `record()` now
  tracks failed keychain writes (`AuditLog.anchor_failures`) and logs a
  one-time warning, instead of silently dropping the wholesale-replacement
  guarantee mid-run.
- **`verify()` distinguishes an unanchored tail from a replacement.** A
  stale anchor that names a row *inside* the chain is now reported as
  `anchor_lag=N` ("chain extends N rows beyond the anchor" — a crash
  between commit and anchoring, or appends without keychain access),
  while an anchor naming no row in the chain is reported as a
  replacement/rollback. Both remain `ok=False`; the diagnosis differs.
- **Error messages in audit rows are clipped** (200 chars). Exception
  text from other libraries can embed URLs with tokens or payload
  fragments, which does not belong in a metadata-only log.
- **Audit DB file permissions** tightened to owner-only (best-effort
  `0600`), which matters most for the explicitly-permitted plaintext path.
- **First-run key race closed.** `load_or_create_key` reads back the
  stored key after writing, so two processes racing through first run
  converge on one key instead of encrypting with a loser's key.
- **`set_audit_log` now takes the singleton lock** (it was declared and
  unused).
- **llama-server stderr no longer uses an unread `PIPE`** (a child that
  logs > 64 KiB would block on write and hang); stderr goes to a temp
  file whose tail is included in startup-failure errors.
- **All GitHub Actions pinned to commit SHAs** (tags are mutable refs;
  `pypa/gh-action-pypi-publish@release/v1` was a moving branch).
- **Version metadata synced**: `__version__` said 0.2.0 while
  `pyproject.toml` said 0.4.0; both now 0.4.1.

Deferred by decision: local llama-server child runs without `--api-key`
(any same-host process can reach it). Accepted for the current testing
phase; the planned split of Level 3 into a separate distribution changes
the HTTP exposure model and will revisit this.

### Added

- **Hash-chained audit records.** Every row now carries `prev_hash` and
  `row_hash = SHA-256(prev_hash || canonical(fields))`. Altering,
  deleting, or reordering any row breaks the chain. The canonical
  encoding is length-prefixed, so no field value can forge a record
  boundary, and `NULL` encodes distinctly from the empty string.
- **`AuditLog.verify()`** — walks the chain oldest-first and returns a
  `VerifyResult` naming the first row whose recorded hash or predecessor
  link fails.
- **Out-of-band head anchor.** A chain alone cannot detect *wholesale
  replacement* — an attacker with the key can rebuild a consistent chain
  from scratch. The chain head is therefore also stored in the OS
  keychain, refreshed every `anchor_every` rows (default: every write)
  and flushed on `close()`. `verify()` compares chain head to anchor.
- **`VerifyResult.head_anchored`** — states whether the replacement check
  actually ran. A passing verification with `head_anchored=False` means
  the chain is internally consistent but replacement would not have been
  caught (for example, on a host with no keychain). The flag exists so a
  passing result is never read as stronger than it is.
- **`AuditIntegrityError`** — raised when the store cannot be opened in a
  trustworthy state, distinct from a verification *result*.
- **`palimpsests audit verify` CLI.** Runs verification from the command
  line with distinct exit codes (clean / tampered / unanchored /
  operational error), so integrity can be checked in a script or a
  scheduled job, not only from the API.
- **KV-state blob validation.** `load_state` now frames and validates a
  persisted blob's header (size and version bounds) in Python *before* its
  bytes reach llama.cpp's C `state_set`, so a malformed or truncated blob
  is rejected rather than parsed in C. The C parser it guards remains out
  of scope until a disk-backed store ships — at which point persisted
  blobs must also be MAC'd (see `SECURITY.md`).
- **CycloneDX SBOM and a signed GitHub Release.** The release workflow now
  generates a reproducible CycloneDX SBOM of the base install (from a
  clean environment, so build tooling never enters the bill of materials),
  and publishes a GitHub Release carrying the wheel, sdist, and SBOM as
  assets — which also makes this changelog's per-version release links
  resolve. See `RELEASING.md`.

### Breaking

- **A missing SQLCipher build no longer degrades silently to plaintext.**
  Previously, if `sqlcipher3` (the optional `[encryption]` extra) was not
  installed, the audit log accepted the encryption key, ignored it, and
  wrote an unencrypted database. It now raises `AuditIntegrityError`.

  To keep the previous behavior, choose it explicitly:

  ```bash
  pip install 'palimpsests[encryption]'      # preferred: actually encrypt
  # or, accepting a plaintext audit log:
  export PALIMPSESTS_ALLOW_UNENCRYPTED_AUDIT=1
  ```

  In the API, pass `AuditLog(..., allow_unencrypted=True)`. A plaintext
  log is still hash-chained: tampering remains evident, only
  confidentiality is given up.

### Fixed

- **A wrong encryption key now fails at open.** SQLCipher does not
  validate `PRAGMA key` when it is set, so a wrong key previously sailed
  past the constructor — and could initialize a *new* encrypted database
  over what looked like an unreadable one. A sanity read now forces the
  failure immediately.

### Notes

- **The honest boundary is documented, not implied.** An attacker holding
  the encryption key *and* write access to the keychain can forge the
  chain and its anchor together. Detecting that requires committing the
  chain head outside the host's trust boundary — a remote append-only
  log, a notary, a transparency log. Palimpsests does not do this and
  does not claim it. See the audit-log threat model in `SECURITY.md`,
  which also names the residual weaknesses (process-supplied timestamps,
  the `anchor_every` window, no independent audit).
- Tests for this work attack the database file directly with `sqlite3`,
  bypassing `AuditLog` entirely — an attacker does not politely go
  through a class whose API offers no mutation.
- **Coverage-guided fuzzing.** An Atheris (libFuzzer) harness now fuzzes
  the KV-state validator that guards `load_state` — a short deterministic
  regression on every change and a budget nightly
  (`.github/workflows/fuzz.yml`). The C parser the validator guards is
  deliberately out of the harness's scope.
- **Governance and an assurance case are documented.** `GOVERNANCE.md`
  states how decisions are made and where release authority sits;
  `docs/ASSURANCE-CASE.md` is a Claims–Arguments–Evidence argument for the
  security and record-keeping properties, with each claim's residual named
  and a table of the conditions that would defeat it.

## [0.4.0] — 2026-07-08

The **empirical half of level 3**: the real in-process backend now runs a
real model on hardware, and the first benchmark our strongest claim rests
on — the server-side tool loop vs a re-prefill baseline — has been measured.
0.3.0 shipped the level-3 skeleton on a fake backend and claimed no
performance; 0.4.0 brings up the real backend and produces the first number
we can call our own. That number is a **CPU-only 1.5B mechanism sanity
check, not a representative performance figure** — see **Notes**.

### Added

- **Real `LlamaCppBackend` (the `[native]` extra).** The ctypes backend
  that maps `NativeBackend` (the ADR-0002 seam) onto llama.cpp's low-level
  C API — batched `decode`, per-sequence `seq_copy` / `seq_remove`,
  `state_get` / `state_set`, tokenize/detokenize — is now brought online
  and validated on hardware (llama-cpp-python 0.3.33, Qwen2.5-1.5B Q4_K_M,
  CPU). Construction, a tokenize round-trip, and a scheduler/session smoke
  test passed; the vocab / memory / state_seq cross-version shims resolved
  cleanly against the pinned build. The same scheduler, session, and engine
  that 0.3 tested against a fake backend now drive a real model unchanged —
  the point of the ADR-0002 seam.
- **First on-hardware measurement — tool loop (N5) vs re-prefill**
  (`benchmarks/bench_tool_loop.py`, `results/report.md`,
  `results/REPRODUCE.md`). Both arms decode the same content through the
  same backend/model/sampling; the only variable is state control (live KV
  vs re-prefilling the conversation each hop). Result: near-parity at the
  control (1.08× at ~27 prefix tokens, 1 hop) growing to ~7× at ~2979
  prefix tokens / 12 hops, with TTFT near-identical between arms — the win
  comes from avoided re-prefill, and it scales with the re-prefill work
  removed. Expectations were pre-registered before the first number, per
  `BENCHMARKING.md` Rule 0.
- **`benchmarks/RUNBOOK.md` and `benchmarks/config.html`.** The
  hardware-bring-up checklist (primitive-by-primitive backend validation,
  then the benchmark sweep, control first) and a dependency-free static
  command builder for the benchmark.

### Fixed

- **`n_batch` on context creation (`LlamaCppBackend`).** On the first
  hardware run, a large single-call prefill (~3000 tokens) aborted the
  process with `GGML_ASSERT(n_tokens_all <= cparams.n_batch)` inside
  `llama_decode`, because the logical batch size was left at llama.cpp's
  default (2048). The context is now created with `n_batch = n_ctx` so the
  logical batch admits the largest prefill the context can hold. The
  measured decode logic is untouched; smaller configs were unaffected.
- **`_seq_op` version shim (`LlamaCppBackend`).** The newer/older KV
  symbol fallback (`llama_memory_seq_*` vs `llama_kv_cache_seq_*`) is now
  resolved through a small `_first_attr(lib, *names)` helper that looks up
  a runtime-chosen name, replacing a constant-attribute `getattr` chain
  (ruff B009) while preserving the cross-version dispatch intent.

### Notes

- **The measured numbers are a mechanism sanity check, not representative
  performance.** The first run was **CPU-only** (Docker, no GPU) on a
  **1.5B** model with greedy sampling. The *direction and shape* of the
  result — near-parity when there is no prefix to reuse, a growing win as
  the avoided re-prefill work grows — are the finding. Absolute magnitudes
  will differ on GPU and larger models. We do **not** present "7×" as a
  headline; a GPU / larger-model run is the pending next step, and the
  KV-persistence and shared-prefix numbers in `POSITIONING.md` remain
  external **targets** until measured the same way.
- **Cite the measured prefix, not the nominal label.** The benchmark's
  filler heuristic produces fewer tokens than the nominal config name
  (e.g. "4000" is ~2979 measured); the measured column is the honest one.
- **Positioning and roadmap** updated: `POSITIONING.md` gains a "What we
  have measured ourselves" section (clearly separated from the external
  targets), and `ROADMAP.md` moves the real-backend/first-measurement step
  into Done with a GPU/larger-model run as the next measurement priority.

## [0.3.0] — 2026-07-07

The **level-3 serving skeleton is structurally complete**: all six of the
`pal-native` capability flags — `streaming`, `stateful_sessions`,
`continuous_batching`, `server_side_tools`, `shared_prefix`,
`kv_persistence` — are now `True`, implemented and test-covered against a
fake backend behind the ADR-0002 seam. This closes the *architectural*
half of level 3; the *empirical* half (a real backend and measured
performance) is deliberately deferred to 0.4 — see **Notes** below.

### Added

- **Native scheduler (`Scheduler`).** A batch-ready decode loop written
  entirely against the `NativeBackend` protocol (ADR-0002), so it is pure
  Python and fully CI-tested with a fake backend. Structure is
  `queue → batched decode-step → demux`; one `step` builds one batch from
  all active slots and calls `decode` once.
- **Stateless streaming (N1).** `chat_stream` drives a single-slot
  scheduler to completion — the level-3 `streaming` flag.
- **Stateful sessions (N3a).** `NativeSession` holds a scheduler slot
  across turns (`open_slot` / `feed` / `run_turn` / `close_slot`), so
  later turns append to live KV instead of re-prefilling — the
  `stateful_sessions` flag.
- **Concurrent session batching (N3b).** `run_sessions` /
  `Scheduler.run_batch` advance several sessions' turns in one shared
  decode loop — true continuous batching, synchronous, no async imposed
  on callers — the `continuous_batching` flag.
- **Server-side tool loop (N5).** `NativeSession.append_tool_result`
  continues the same turn after an external tool by feeding only the
  result into live KV, with no re-prefill — the `server_side_tools` flag.
- **Per-slot KV position substrate (N-pos).** Each slot tracks `n_past`;
  every decode carries `start_pos`. The invisible substrate shared-prefix
  and persistence both build on — a copied or restored KV simply starts
  at a nonzero position.
- **Shared-prefix KV (N4).** A prefix holder decodes a system prompt once
  and copies it into each session's slot instead of recomputing it
  (scheduler primitives `reserve_prefix_holder` / `warm_prefix` /
  `copy_prefix_to_slot`; engine-side registry keyed by exact prefix
  tokens, opt-in via `share_prefixes`) — the `shared_prefix` flag.
- **KV persistence (N6).** `NativeSession.save_state` / `load_state`
  serialize a session's KV to a self-contained blob (the position packed
  into a header) and restore it without re-prefilling — the
  `kv_persistence` flag.
- **Content-addressed KV store (N6b).** `KVStore` / `InMemoryKVStore`
  address a saved state by a hash of the tokens that produced it, not by
  an opaque path — "LMCache for edge," layered over N6.
- **ADR-0001 / ADR-0002.** The two decisions the level rests on: the
  backend is llama.cpp's low-level C API, and it runs in-process with the
  scheduler/session tested via a fake backend, the real one validated on
  hardware.
- **`docs/BENCHMARKING.md`, `docs/ROADMAP.md`, `docs/POSITIONING.md`.**
  The measurement protocol, the working plan, and the honest positioning
  (audiences, the regulated-sector angle, and a target-vs-measured
  performance table).
- **`SECURITY.md`, `CODE_OF_CONDUCT.md`.** A private-disclosure policy
  with a regulated-sector security posture (EU AI Act Art. 12 / 26(6)
  mapping), and the Contributor Covenant 2.1.

### Changed

- **`NativeEngine` is no longer a placeholder.** In 0.2.0 it was a
  registered stub: `control_level=3` with every flag `False` and every
  operation refusing. It now implements the full serving skeleton behind
  the fake-backend seam, with all six capability flags `True`,
  `open_session` returning a live `NativeSession`, and the prefix registry
  wired in. (This corrects the 0.2.0 note that described level 3 as "not
  implemented yet.")
- **README, roadmap, and positioning** updated to reflect the completed
  skeleton and the gap-forward positioning (a composition claim — no
  single system combines continuous batching + shared-prefix KV +
  KV-persistence under one abstraction for agentic edge workloads,
  cross-platform — with the mechanism scope stated honestly).

### Notes

- **This release is the skeleton, not a running level-3 engine on
  hardware.** Every capability flag being `True` means the *mechanism* is
  implemented and tested against a fake backend — it does **not** mean a
  real model runs through level 3, nor that any speedup has been measured.
  The real in-process `LlamaCppBackend` (behind the `[native]` extra) is
  not shipped here and is validated only on hardware with a GGUF model.
- **No performance numbers are claimed.** The figures in
  `docs/POSITIONING.md` are external published results used as orientation
  targets, explicitly labeled as such. Producing our own numbers, against
  a tuned baseline under `docs/BENCHMARKING.md`, is the point of **0.4**.
- **0.4 will be the empirical release:** the real backend, the first
  on-hardware benchmarks (starting with the tool-loop-vs-re-prefill case,
  our strongest claimed advantage), and any capability the measurements
  justify keeping or cutting.

## [0.2.0] — 2026-07-06

The three-level architecture is now structurally complete: all three
control levels exist behind one `InferenceEngine` contract.

### Added

- **Level 2 — llama.cpp adapter (`LlamaCppEngine`).** The first *control*
  level: Palimpsests spawns and owns a `llama-server` subprocess, so the
  full `EngineMemoryConfig` (context size, GPU offload, flash attention,
  KV-cache quantization, mmap, draft model) is applied as real launch
  flags rather than ignored. Two modes: spawn (own the server from a
  model path) and attach (talk to a user-run server by URL). Opt-in via
  `PALIMPSESTS_LLAMACPP_MODEL`.
- **Managed subprocess lifecycle (`LlamaServerProcess`).** Free-port
  allocation, spawn, readiness by health poll, early-death detection, and
  idempotent shutdown — scoped to `llama-server` for now.
- **Level 3 slot — `NativeEngine`.** A registered, honest placeholder:
  `control_level=3` with every feature flag `False`, every operation
  refusing with `CapabilityUnsupported`, and `is_available()` `False`.
  The serving service (continuous batching, shared-prefix KV, server-side
  tool loop, KV persistence) is not implemented yet.
- **Block-memory retrieval (`BlockMemory`).** Evicted context is embedded
  and stored in SQLite; the most relevant blocks are retrieved back on
  demand (numpy cosine, no vector DB). Injectable embedder, defaulting
  through the active engine's `/api/embeddings`. Backing store shared with
  future KV persistence under `<workspace>/.context-memory/`.
- **Block memory wired into the chat flow.** `chat` now stores evicted
  messages and, lazily (only when eviction happened), retrieves relevant
  blocks back as a single prepended system message. Graceful: without an
  embed-capable engine or numpy, chat behaves exactly as before.
- **Ollama embeddings.** `OllamaEngine.embed()` exposes `/api/embeddings`,
  the default source for block-memory vectors.
- **`docs/USAGE.md`** — a run + settings guide for the current state.

### Changed

- `AppContext.engines` widened from `OllamaEngine` to the `InferenceEngine`
  protocol now that multiple adapters coexist. Callers read capabilities,
  never the concrete type, so nothing downstream changed.
- The `[llamacpp]` extra is now empty and documented: the server-subprocess
  approach needs the `llama-server` binary out-of-band, not a Python
  package. `numpy` moved to its own `[embeddings]` extra (and `[dev]`).
- Development status classifier is Beta; README, roadmap, and install
  instructions updated to reflect levels 1–2 shipped and the level-3 slot.

## [0.1.0] — 2026-07-06

Initial release.

### Added

- **Level 1 — Ollama adapter (`OllamaEngine`).** Thin HTTP client to an
  external Ollama daemon: streaming chat, model listing, availability
  probe, and the subset of `EngineMemoryConfig` Ollama honors.
- **The engine contract.** `InferenceEngine` protocol, `BaseInferenceEngine`
  (derives `chat` from `chat_stream`, refuses sessions by default),
  `EngineCapabilities`, `EngineMemoryConfig` (with the flash-attention
  prerequisite for KV-quant enforced), and the level-3 `InferenceSession`
  protocol.
- **Context-window manager.** Sink/window/evict fitting to a token budget,
  reporting what it evicted.
- **Registry** — one active engine globally (radio, not checkbox).
- **Audit log** — append-only, encrypted at rest (SQLCipher) with a key
  from the OS keychain, falling back to an ephemeral key headless.
- **CLI** — `chat`, `models`, `engine list` / `engine use`.

[Unreleased]: https://github.com/Assault-Consulting/Palimpsests/compare/v0.17.0...HEAD
[0.17.0]: https://github.com/Assault-Consulting/Palimpsests/releases/tag/v0.17.0
[0.16.1]: https://github.com/Assault-Consulting/Palimpsests/releases/tag/v0.16.1
[0.16.0]: https://github.com/Assault-Consulting/Palimpsests/releases/tag/v0.16.0
[0.15.0]: https://github.com/Assault-Consulting/Palimpsests/releases/tag/v0.15.0
[0.14.1]: https://github.com/Assault-Consulting/Palimpsests/releases/tag/v0.14.1
[0.14.0]: https://github.com/Assault-Consulting/Palimpsests/releases/tag/v0.14.0
[0.13.1]: https://github.com/Assault-Consulting/Palimpsests/releases/tag/v0.13.1
[0.13.0]: https://github.com/Assault-Consulting/Palimpsests/releases/tag/v0.13.0
[0.12.0]: https://github.com/Assault-Consulting/Palimpsests/releases/tag/v0.12.0
[0.11.0]: https://github.com/Assault-Consulting/Palimpsests/releases/tag/v0.11.0
[0.10.0]: https://github.com/Assault-Consulting/Palimpsests/releases/tag/v0.10.0
[0.9.0]: https://github.com/Assault-Consulting/Palimpsests/releases/tag/v0.9.0
[0.8.0]: https://github.com/Assault-Consulting/Palimpsests/releases/tag/v0.8.0
[0.7.0]: https://github.com/Assault-Consulting/Palimpsests/releases/tag/v0.7.0
[0.6.0]: https://github.com/Assault-Consulting/Palimpsests/releases/tag/v0.6.0
[0.5.0]: https://github.com/Assault-Consulting/Palimpsests/releases/tag/v0.5.0
[0.4.0]: https://github.com/Assault-Consulting/Palimpsests/releases/tag/v0.4.0
[0.3.0]: https://github.com/Assault-Consulting/Palimpsests/releases/tag/v0.3.0
[0.2.0]: https://github.com/Assault-Consulting/Palimpsests/releases/tag/v0.2.0
[0.1.0]: https://github.com/Assault-Consulting/Palimpsests/releases/tag/v0.1.0
