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
