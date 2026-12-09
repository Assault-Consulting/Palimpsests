### Changed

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

### Added

- **Advisory note `tool_call_unanswered`.** A reader now names each
  `TOOL_CALL` that no `TOOL_RESULT` in the chain answers. It is a note,
  not a verdict: the tool may have finished, and a chain still being
  written may yet receive the result. `docs/WRITER-SURFACE.md` had named
  this note since 0.15 while no reader raised it; now one does.
