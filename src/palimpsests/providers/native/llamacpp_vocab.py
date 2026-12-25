# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0

"""A model's vocabulary over llama.cpp: text in, tokens out, and back.

Split from ``llamacpp_backend`` so that it can be exercised on a
vocabulary alone, without a context or weights (llama.cpp ships
vocabulary-only GGUF files for exactly that).

Text is text
------------
A vocabulary holds tokens that are not text: the marks that end a turn,
open a role, begin a tool call. Each has a written form
(``<|im_end|>``, ``<|start_header_id|>``). llama.cpp can read those
forms in a text as the marks themselves (``parse_special``). For text
that came from outside the code that composes a conversation — a user's
message, a tool's result, a file — that is an injection one layer below
any prompt: the text speaks to the model in a role it was never given.

So ``tokenize`` reads text as text by default: ``parse_special=False``.
Only code that composes a template out of marks it chose itself passes
``parse_special=True``.

``parse_special=False`` is not enough by itself. llama.cpp reads the
written form of a token the model's maker *added* to the vocabulary
(``LLAMA_TOKEN_ATTR_USER_DEFINED``) as that token whatever it is told,
and some models keep their turn and role marks among those. So with
``parse_special=False`` the text is also cut inside every written form
of a control or added token and read in pieces: no such form is ever
read whole. The cost is confined to texts that contain such a form, and
there it is the intent: the form is read as the letters it is made of.
On a SentencePiece vocabulary each piece after a cut may gain the
tokenizer's leading space.

What this does not do: it does not make a conversation rendered as
``role: content`` lines safe against a text that contains a line
``system: ...``. That is the renderer's to solve, with marks placed by
code; it is named as an open risk in docs/THREAT_MODEL.md, section 6.

Provisional: these methods are not part of the consumer surface
(docs/CONSUMER-SURFACE.md) and may change before 1.0.
"""
from __future__ import annotations

import ctypes
import logging
import re
from collections.abc import Sequence

log = logging.getLogger(__name__)

# llama.h, enum llama_token_attr. Read from the library when it exports
# them; these are the values it has had since the enum appeared.
_ATTR_CONTROL = 1 << 3
_ATTR_USER_DEFINED = 1 << 4


def _first(lib, *names):
    for name in names:
        fn = getattr(lib, name, None)
        if fn is not None:
            return fn
    return None


class LlamaVocab:
    """The vocabulary calls of llama.cpp behind one handle.

    ``lib`` is ``llama_cpp.llama_cpp`` (or anything with the same calls);
    ``vocab`` is the handle those calls take: the vocabulary object in
    newer llama.cpp, the model in older.
    """

    def __init__(self, lib, vocab) -> None:
        self._lib = lib
        self._vocab = vocab
        self._n_vocab = _first(lib, "llama_vocab_n_tokens", "llama_n_vocab")
        self._get_attr = _first(lib, "llama_vocab_get_attr", "llama_token_get_attr")
        self._control = int(getattr(lib, "LLAMA_TOKEN_ATTR_CONTROL", _ATTR_CONTROL))
        self._user_defined = int(
            getattr(lib, "LLAMA_TOKEN_ATTR_USER_DEFINED", _ATTR_USER_DEFINED)
        )
        # Built on the first plain-text tokenize: one pass over the vocabulary.
        self._guard_ready = False
        self._inside: re.Pattern[str] | None = None
        self._marks: frozenset[int] = frozenset()

    # ─── what the vocabulary holds ────────────────────────────────────────

    def n_vocab(self) -> int:
        """How many tokens the vocabulary has."""
        if self._n_vocab is None:
            raise RuntimeError("this llama.cpp build cannot say how many tokens a model has")
        return int(self._n_vocab(self._vocab))

    def token_attr(self, token: int) -> int:
        """The attribute bits llama.cpp keeps for a token (``llama_token_attr``)."""
        if self._get_attr is None:
            raise RuntimeError("this llama.cpp build cannot say what a token is")
        return int(self._get_attr(self._vocab, int(token)))

    def is_control(self, token: int) -> bool:
        """Is this token a mark of the model's (control), not text?"""
        return bool(self.token_attr(token) & self._control)

    def is_user_defined(self, token: int) -> bool:
        """Was this token added to the vocabulary by the model's maker?"""
        return bool(self.token_attr(token) & self._user_defined)

    def token_piece(self, token: int, *, special: bool = True) -> bytes:
        """The bytes one token is written as.

        With ``special=False`` a control token has no bytes. The bytes of
        an ordinary token may be part of a multi-byte character: join the
        pieces of a sequence before decoding them.
        """
        size = 64
        for _ in range(2):
            piece = (ctypes.c_char * size)()
            n = self._lib.llama_token_to_piece(self._vocab, int(token), piece, size, 0, special)
            if n >= 0:
                return bytes(piece[:n])
            size = -n  # it says how much room it needs
        raise RuntimeError(f"token {token} could not be written out")

    # ─── text to tokens ───────────────────────────────────────────────────

    def tokenize(
        self, text: str, *, add_special: bool = True, parse_special: bool = False
    ) -> list[int]:
        """Text to token ids.

        ``add_special`` adds the model's beginning-of-sequence token.
        ``parse_special=False`` (the default) reads the text as text: no
        written form of a mark in it becomes the mark. Pass ``True`` only
        for a template composed by code out of marks it chose.
        """
        if parse_special:
            return self._tokens(text, add_special, True)
        if not self._guard_ready:
            self._build_guard()
        if self._inside is None:
            return self._tokens(text, add_special, False)
        # One character into every written form of a mark: read in such
        # pieces, no form is whole.
        cuts = sorted({found.start() + 1 for found in self._inside.finditer(text)})
        out: list[int] = []
        for begin, end in zip([0, *cuts], [*cuts, len(text)], strict=True):
            out += self._tokens(text[begin:end], add_special and begin == 0, False)
        return out

    def _tokens(self, text: str, add_special: bool, parse_special: bool) -> list[int]:
        raw = text.encode("utf-8")
        size = len(raw) + 16  # tokens <= bytes + the special ones
        for _ in range(2):
            buf = (ctypes.c_int32 * size)()
            n = self._lib.llama_tokenize(
                self._vocab, raw, len(raw), buf, size, add_special, parse_special
            )
            if n >= 0:
                return [int(buf[i]) for i in range(n)]
            size = -n  # it says how much room it needs
        raise RuntimeError("llama_tokenize failed to size its buffer")

    def _build_guard(self) -> None:
        """Learn the written forms a plain text must never be read as."""
        self._guard_ready = True
        if self._n_vocab is None or self._get_attr is None:
            log.warning(
                "this llama.cpp build does not say what a token is: text is read "
                "without control tokens, but a token the model's maker added to the "
                "vocabulary may still be read from its written form"
            )
            return
        mask = self._control | self._user_defined
        forms: dict[int, str] = {}
        for token in range(self.n_vocab()):
            if self.token_attr(token) & mask:
                form = self.token_piece(token, special=True).decode("utf-8", errors="replace")
                if len(form) > 1:
                    forms[token] = form
        self._marks = frozenset(forms)
        if forms:
            longest_first = sorted(set(forms.values()), key=len, reverse=True)
            # A lookahead, so that forms that overlap are all found.
            self._inside = re.compile(
                "(?=" + "|".join(re.escape(form) for form in longest_first) + ")"
            )

    def marks(self) -> frozenset[int]:
        """The tokens a plain text is never read as: control tokens and
        tokens added by the model's maker, whose written form is longer
        than one character."""
        if not self._guard_ready:
            self._build_guard()
        return self._marks

    # ─── tokens to text ───────────────────────────────────────────────────

    def detokenize(self, tokens: Sequence[int], *, special: bool = True) -> str:
        """Token ids to text.

        ``special=True`` (the default, as before) writes a control token
        out as its written form; ``special=False`` gives it no text.
        Bytes are joined before decoding: one character may span tokens.
        """
        out = bytearray()
        for token in tokens:
            out.extend(self.token_piece(int(token), special=special))
        return out.decode("utf-8", errors="replace")
