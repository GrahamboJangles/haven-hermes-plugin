"""Regression tests for the haven-hermes-plugin adapter (fix #3) + its modules.

Two layers, no network and no Hermes runtime needed:
A) module-level probes across the package sources (httpx symbol scan, ast.parse)
B) packing rules exercised through split.py itself -- the single source of truth
   since the modularization (adapter._split_message is now a thin wrapper).

Run: python tests/test_adapter_regressions.py   (pytest-compatible: run pytest <this file> too)

Source targets: every *.py at the repo root (adapter.py, split.py, state.py,
webhook_http.py, ...), so the guards follow the code as it moves between files.
HAVEN_ADAPTER_PATH may add a live tree's adapter.py to the scan set; the repo
copies are always scanned.
"""
import ast
import httpx
import os
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from split import split_message, utf16_len as _utf16_len  # single source since extraction

# Repo-relative by default (each side's clone keeps the package at the repo root);
# set HAVEN_ADAPTER_PATH to also scan a live tree or another checkout.
ADAPTER = Path(
    os.environ.get("HAVEN_ADAPTER_PATH")
    or REPO_ROOT / "adapter.py"
)
MODULES = sorted(p for p in REPO_ROOT.glob("*.py"))
if ADAPTER.exists() and ADAPTER not in MODULES:
    MODULES.append(ADAPTER)
SRC = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in MODULES)


def test_httpx_symbols_exist():
    """fix #1: every httpx.X referenced anywhere in the package must exist in the installed httpx."""
    names = sorted(set(re.findall(r"httpx\.([A-Za-z_][A-Za-z0-9_]*)", SRC)))
    missing = [n for n in names if not hasattr(httpx, n)]
    assert missing == [], f"missing httpx symbols: {missing}"


def test_no_dnstmout_in_except_tuple():
    for p in MODULES:
        src = p.read_text(encoding="utf-8", errors="replace")
        ast.parse(src)  # fix #1 also guards syntax
        hits = [ln for ln in src.splitlines() if "DNSTimeout" in ln]
        assert all(ln.strip().startswith("#") for ln in hits), \
            f"DNSTimeout must only appear in comments ({p.name})"


def test_blank_lines_preserved():
    assert split_message("A\n\nB", 50) == ["A\n\nB"]
    parts = split_message("\n\nHello\n\n\nworld\n\n", 50)
    assert parts == ["Hello\n\n\nworld"]


def test_chunk_edges_and_limits():
    for content, lim in [("x" * 130, 50), ("A\nB", 50), ("pile\U0001F479x\n\ny", 3), ("", 50)]:
        parts = split_message(content, lim)
        for p in parts:
            assert _utf16_len(p) <= lim
            assert not p.startswith("\n") and not p.endswith("\n")
        hard_split = any(_utf16_len(line) > lim for line in content.split("\n"))
        if not hard_split:
            assert "\n".join(parts) == content.strip("\n")


def test_shared_pacing_constant_present():
    assert "_WEBHOOK_MIN_GAP = 2.1" in SRC
    assert SRC.count("self._next_webhook_at") >= 5
    assert "post-send transport failure" in SRC  # fix #2 guard present


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print("PASS", fn.__name__)
    print(f"{len(fns)} regression tests OK")