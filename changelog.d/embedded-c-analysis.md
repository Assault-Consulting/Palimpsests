### Security

- **The C core is analysed and fuzzed.** CodeQL now covers C beside
  Python and the workflows, from a build of `embedded/pala` it watches. A
  libFuzzer harness, `fuzz/fuzz_pala_c.c`, drives the C verifier with
  arbitrary bytes cut into headers and holds the encoder to four
  properties, under the address and undefined-behaviour sanitizers:
  200 000 runs on every change, fifteen minutes nightly. Its seeds are
  derived from the frozen vectors at run time.
