### Fixed

- **A serve installed on or after 4 December 2026 answered every request
  with 500.** `opentelemetry-api` 1.46.0, released that day, made the
  arguments of `get_logger()` keyword-only; FastAPI 0.165.1, which the
  `serve` extra installs and which requires `opentelemetry-api`, calls
  it with positional ones. Nothing in this package changed: a fresh
  `pip install 'palimpsests[serve]'` of 0.16.0 resolved to the two
  together. The `serve` extra now requires `opentelemetry-api<1.46`
  until a FastAPI release calls it by keyword. An environment installed
  before that day is not affected. For 0.16.0, the remedy is
  `pip install 'opentelemetry-api<1.46'`.
