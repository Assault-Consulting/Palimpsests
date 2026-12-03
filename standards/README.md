<!--
SPDX-FileCopyrightText: 2026 Assault Consulting
SPDX-License-Identifier: Apache-2.0
-->

# standards/

Publication tooling for specification documents: sources written in
kramdown-rfc markdown are rendered to RFCXML v3 and plain text by
`kdrfc` (with `xml2rfc` doing the final rendering). The CI job
(`.github/workflows/spec-build.yml`) builds every `draft-*.md` in this
directory, checks that every literal block survives into the rendered
text verbatim (`check_render.py`), and fails on either — the same
gate-not-taste posture as the rest of the repo's CI. The rendered
`.xml` and `.txt` are uploaded as the `rendered-drafts` workflow
artifact.

## Sources

- `draft-sparysh-pala-audit-00.md` — *PALA-1: A Tamper-Evident Audit
  Record Format for Constrained and Disconnected Deployments*. Submitted
  to the IETF as an Internet-Draft (individual submission) on
  2026-09-02, posted 2026-09-03, expires 2027-03-07.
  <https://datatracker.ietf.org/doc/draft-sparysh-pala-audit/>

  The document presents the frozen PALA-1 v1.0 wire format as it is; it
  does not revise it. Nothing in `docs/specs/pala-1/` changes because a
  publication document exists, and the test vectors remain the
  normative artefact for interoperability.

- `draft-sparysh-pala-audit-01.md` — posted 2026-10-02, expires
  2027-04-05; submitted from the `rendered-drafts` artifact
  of commit `4c7d2005`. Literal blocks restored, references corrected,
  related work on signed syslog (RFC 5848) and systemd journal Forward
  Secure Sealing, and a section relating PALA-1 to
  `draft-kuehlewind-audit-architecture`. Its "Changes from -00" appendix
  lists every change.

- `draft-sparysh-pala-audit-02.md` — posted 2026-10-22, expires
  2027-04-25; submitted from the `rendered-drafts` artifact of commit
  `94ce46d9`. Corrects the key-identifier description in §8, carries the
  statement construction with the root in its payload, renders the
  test-vector table as a table, adds the project page to the authors'
  addresses. Its "Changes from -01" appendix lists every change.

- `draft-sparysh-pala-audit-03.md` — posted 2026-12-03, expires
  2027-06-06; submitted from the `rendered-drafts` artifact of this
  source as merged in `024dace7`; the posted text is byte-identical to
  the CI rendering of that source. A Privacy Considerations section
  with the keyed payload digest of inference profile r10; statement
  identity (one accepted encoding, `statement_id`); the body-key rule
  of `CLARIFICATIONS.md` C-10; seven further security boundaries; the
  refusal, identity and keyed-digest vectors; the root-carrying
  construction reproduced outside the project (run B4); related work
  re-checked against current revisions. Its "Changes from -02" appendix
  lists every change.

Local build:

```bash
pip install xml2rfc
gem install kramdown-rfc
kdrfc -3 standards/draft-<name>.md   # produces .xml and .txt alongside
```

Conventions for sources here: one document per file, named exactly as
its publication name; the rendered `.xml`/`.txt` are build outputs and
are not committed; content changes follow the repository's PR-and-
non-author-review convention like every other document.

**Submit what CI rendered, nothing else.** The file uploaded to the
datatracker is the `.xml` from the `rendered-drafts` artifact of the
commit being submitted. The -00 upload was rendered outside CI, by a
kramdown-rfc version that reads a line of three backticks as an inline
code span rather than a fence: seven literal blocks, including the
verification pseudocode, were flattened into running text, and its
reference list was built from hand-written stubs. Sources use `~~~`
fences, a table is preceded by a blank line, and `check_render.py`
fails a source whose blocks do not survive or whose table syntax leaks
into the render.

A submitted revision is immutable — the IETF archive keeps every
revision permanently and a posted draft cannot be withdrawn. Changes to
a submitted document therefore land as a new revision, not as an edit
to the one already posted.

## Known defects in posted revisions

Posted text cannot be corrected in place; each defect below is fixed in
the next revision and, where a check can catch its class, by
`check_render.py`.

- **-00:** all seven literal blocks flattened into running text, the
  verification pseudocode included; reference list built from
  hand-written stubs (an empty co-author entry, missing months, wrong
  authors on RFC 9679). Rendered outside CI. Fixed in -01.
- **-01:** in the test-vector section, the table listing the twelve
  records of the vector chain is rendered as a paragraph with its `|`
  syntax visible: it follows a closing `~~~` with no blank line, so
  kramdown read it as paragraph text. The expected-results block and
  every hash are intact, and the vectors themselves are published
  separately. `check_render.py` now fails on leaked table syntax. Fixed
  in -02.
- **-00 and -01:** the transparency section describes the Signed
  Statement's key identifier as the COSE Key Thumbprint "truncated to its
  first 20 bytes", and builds a paragraph on that. No published
  statement was ever constructed that way: the key identifier has always
  been the full RFC 9679 thumbprint (32 bytes), in the vectors, in the
  code and in both bridge runs. Fixed in -02.
- **-02:** the bodies section argues that a `seq`-derived nonce is
  unique by construction, which holds for the records of a chain but
  not for every ciphertext under a key: records lost before they
  reached storage, a restored chain continued, and a torn tail all
  leave a `seq` that is written again (`CLARIFICATIONS.md` C-10). Fixed
  in -03.

## Queued for -04

Carried over; none is reason enough on its own to post a revision.

- Implementation status: the reciprocal Agent Action Capsule run, if it
  happens; a registration with a transparency service operated by an
  unrelated party, if it happens; an independent reading of the
  inference profile, once on the record; an independent reproduction of
  the statement under `-19`.
- Before rendering: re-check every Internet-Draft description against
  the revision its reference now resolves to; references follow the
  latest revision, descriptions do not.
- Rendering: the source emits RFC XML v2, which the submission tool
  converts; idnits3 reports every v2 element as deprecated (218
  warnings on -03, none blocking). `v: 3` in the front matter makes
  kramdown-rfc emit v3; the render check must pass on it unchanged.
