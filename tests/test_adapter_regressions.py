"""Regression tests for the haven-hermes-plugin adapter (fix #3).

Two layers, no network and no Hermes runtime needed:
A) module-level probes on the live adapter source (httpx symbol scan, ast.parse)
B) behavioral replicas of the patched _split_message packing rules.

Run: python test_adapter_regressions.py   (pytest-compatible: run pytest <this file> too)
"""
import ast
import httpx
import os
import re
import pathlib

# Repo-relative by default (each side's clone keeps adapter.py at the repo root);
# set HAVEN_ADAPTER_PATH to test a live tree or another checkout.
ADAPTER = pathlib.Path(
    os.environ.get("HAVEN_ADAPTER_PATH")
    or pathlib.Path(__file__).resolve().parent.parent / "adapter.py"
)


def _utf16_len(s):
    return sum(2 if ord(c) > 0xFFFF else 1 for c in s)


def _utf16_take(s, n):
    out, tot = [], 0
    for ch in s:
        w = 2 if ord(ch) > 0xFFFF else 1
        if tot + w > n:
            break
        out.append(ch); tot += w
    joined = "".join(out)
    return joined, s[len(joined):]


def split_like_adapter(content, limit):
    """Replica of adapter._split_message as patched 2026-12-19 (fix #6)."""
    paragraphs = content.split("\n")
    chunks = []
    current = ""
    for paragraph in paragraphs:
        if _utf16_len(paragraph) > limit:
            if current:
                chunks.append(current); current = ""
            rest = paragraph
            while rest:
                piece, rest = _utf16_take(rest, limit)
                chunks.append(piece)
            continue
        candidate = f"{current}\n{paragraph}" if current else paragraph
        if _utf16_len(candidate) > limit:
            chunks.append(current); current = paragraph
        else:
            current = candidate
    if current:
        chunks.append(current)
    chunks = [c.strip("\n") for c in chunks]
    chunks = [c for c in chunks if c]
    return chunks or [_utf16_take(content, limit)[0]]


def test_httpx_symbols_exist():
    """fix #1: every httpx.X referenced in the adapter must exist in the installed httpx."""
    src = ADAPTER.read_text(encoding="utf-8")
    names = sorted(set(re.findall(r"httpx\.([A-Za-z_][A-Za-z0-9_]*)", src)))
    missing = [n for n in names if not hasattr(httpx, n)]
    assert missing == [], f"missing httpx symbols: {missing}"


def test_no_dnstmout_in_except_tuple():
    src = ADAPTER.read_text(encoding="utf-8")
    ast.parse(src)  # fix #1 also guards syntax
    hits = [ln for ln in src.splitlines() if "DNSTimeout" in ln]
    assert all(ln.strip().startswith("#") for ln in hits), "DNSTimeout must only appear in comments"


def test_blank_lines_preserved():
    assert split_like_adapter("A\n\nB", 50) == ["A\n\nB"]
    parts = split_like_adapter("\n\nHello\n\n\nworld\n\n", 50)
    assert parts == ["Hello\n\n\nworld"]


def test_chunk_edges_and_limits():
    for content, lim in [("x" * 130, 50), ("A\nB", 50), ("pile\U0001F479x\n\ny", 3), ("", 50)]:
        parts = split_like_adapter(content, lim)
        for p in parts:
            assert _utf16_len(p) <= lim
            assert not p.startswith("\n") and not p.endswith("\n")
        hard_split = any(_utf16_len(line) > lim for line in content.split("\n"))
        if not hard_split:
            assert "\n".join(parts) == content.strip("\n")


def test_shared_pacing_constant_present():
    src = ADAPTER.read_text(encoding="utf-8")
    assert "_WEBHOOK_MIN_GAP = 2.1" in src
    assert src.count("self._next_webhook_at") >= 5
    assert "post-send transport failure" in src  # fix #2 guard present


if __name__ == "__main__":
    import sys
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print("PASS", fn.__name__)
    print(f"{len(fns)} regression tests OK")
