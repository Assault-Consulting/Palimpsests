### Fixed

- **A serve asked to terminate closes its chain.** On `SIGTERM` — what
  systemd, `docker stop` and Kubernetes send for an orderly stop — and on
  `CTRL_BREAK` on Windows, the web server shut down and then raised the
  signal again, which ended the process before the chain received
  `WRITER_CLOSE`. The records were all there and the chain verified, but
  the stop read as a crash: no `audit chain closed` line with the head to
  anchor, and `boot_ended_without_close` after the next start. The serve
  now holds the signal until the chain is closed and then lets it end the
  process, so the exit status a supervisor sees is the same as before.
  Seen on 0.16.1 and 0.17.0; earlier releases were not checked. An
  interrupt (Ctrl+C) was not affected. A stop that cannot be caught — `SIGKILL`, a
  closed console window, a power cut — still leaves the chain without the
  record, and the reader still says so.
