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
