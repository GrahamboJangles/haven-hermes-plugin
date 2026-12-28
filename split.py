"""Pure UTF-16-aware message-splitting helpers (modularization step 1, Jarvis side).

Extracted verbatim from adapter.py (module-level helpers + the packing body of
``_split_message``) so the logic lives in one importable place. The adapter's
``_split_message`` method becomes a thin wrapper that computes the per-chat
limit and delegates here.

The regression guard (tests/test_adapter_regressions.py) replicates this
packing -- keep the two in sync; once the wiring lands, the test should import
``split_message`` from here instead of carrying its own replica.

Loader constraint (verified): the plugin is imported as a package
(``__init__.py`` does ``from .adapter import register``), so sibling modules
must be imported via relative imports (``from .split import split_message``).
"""

from __future__ import annotations


def utf16_len(text: str) -> int:
    """UTF-16 code units of ``text``: Haven's webhook route measures the 4000-char content cap
    with JS ``string.length`` (server.js:1754), which counts each astral character (emoji,
    many CJK-extension glyphs) as 2. Python ``len`` counts codepoints, so astral-heavy replies
    measured in codepoints can exceed the wire cap; every split here measures in these units."""
    return sum(2 if ord(ch) > 0xFFFF else 1 for ch in text or "")


def utf16_take(text: str, budget: int) -> tuple[str, str]:
    """Split ``text`` at the largest prefix fitting ``budget`` UTF-16 units -> (taken, rest)."""
    units = 0
    for i, ch in enumerate(text):
        u = 2 if ord(ch) > 0xFFFF else 1
        if units + u > budget:
            return text[:i], text[i:]
        units += u
    return text, ""


def split_message(content: str, limit: int) -> list[str]:
    """Pack ``content`` into chunks of at most ``limit`` UTF-16 code units.

    Unit-aware packing: Haven's webhook route caps 'content' at 4000 UTF-16 code units
    (server.js:1754 measures with JS string.length, surrogate pairs = 2). Codepoint
    math (len) undercounts astral text (emoji), letting astral-heavy replies build
    over-cap chunks the server 400s and the reply then silently drops.
    2026-12-19 fix #6 (low): preserve blank lines. The old comprehension
    dropped every empty line and rejoined with "\\n", collapsing paragraph
    breaks. Pack ALL lines; strip blank runs only at chunk EDGES.
    """
    paragraphs = content.split("\n")
    chunks: list[str] = []
    current = ""
    for paragraph in paragraphs:
        if utf16_len(paragraph) > limit:
            if current:
                chunks.append(current)
                current = ""
            rest = paragraph
            while rest:
                piece, rest = utf16_take(rest, limit)
                chunks.append(piece)
            continue
        candidate = f"{current}\n{paragraph}" if current else paragraph
        if utf16_len(candidate) > limit:
            chunks.append(current)
            current = paragraph
        else:
            current = candidate
    if current:
        chunks.append(current)
    chunks = [c.strip("\n") for c in chunks]
    chunks = [c for c in chunks if c]
    return chunks or [utf16_take(content, limit)[0]]