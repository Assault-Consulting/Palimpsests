### Security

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

- `LlamaCppBackend`: `n_vocab()`, `token_attr()`, `token_piece()`,
  `is_control()`, `detokenize(..., special=False)`, and the vocabulary
  layer `palimpsests.providers.native.llamacpp_vocab.LlamaVocab`, usable
  on a vocabulary-only GGUF. Provisional: not part of the consumer
  surface.
- `NativeBackendError` (a `RuntimeError`): a llama-cpp-python build that
  lacks a call the backend makes, a missing model file, a file llama.cpp
  cannot load and a context that cannot be made are each refused with
  what is wrong and what to do.

### Changed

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
