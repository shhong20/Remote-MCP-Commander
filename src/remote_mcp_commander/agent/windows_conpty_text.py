"""Monotonic UTF-8 projection of bounded, append-only native terminal output."""
from __future__ import annotations

import codecs


class RetainedUtf8Output:
    """One owner feeds retained byte prefixes; incomplete characters wait for more data.

    VT escape sequences and CR/LF bytes are retained. This is a text stream,
    not a terminal screen emulator or a sanitizer for rendering in a browser.
    """

    def __init__(self, byte_limit: int) -> None:
        if not 1 <= byte_limit <= 262144:
            raise ValueError("invalid terminal output limit")
        self._limit = byte_limit
        self._raw = b""
        self._text = ""
        self._final = False
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

    def update(self, raw: bytes, *, final: bool = False) -> str:
        if len(raw) > self._limit or not raw.startswith(self._raw):
            raise ValueError("terminal output is not a bounded append-only prefix")
        if self._final:
            if raw != self._raw:
                raise ValueError("terminal output changed after finalization")
            return self._text
        if raw != self._raw or final:
            self._text += self._decoder.decode(raw[len(self._raw):], final=final)
            self._raw = raw
        self._final = final
        return self._text
