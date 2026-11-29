### Changed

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
