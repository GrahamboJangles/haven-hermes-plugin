"""Persistent adapter state: the haven-adapter-state.json ledger (modularization, Jarvis side).

Extracted verbatim from adapter.py: the state-file path helper plus the load/save/
note/annotate methods. The containers these methods operate on (_sent_ids,
_foreign_webhooks, _user_id_map, _received, _received_max, _status_cards,
_state_path) are declared in HavenAdapter.__init__ (adapter core) -- this mixin
moves the methods, not the state declaration.

Loader constraint (verified): the plugin is imported as a package
(``__init__.py`` does ``from .adapter import register``), so sibling modules
must be imported via relative imports.
"""

from __future__ import annotations

import json
import logging
import os
import time
from collections import deque
from pathlib import Path

logger = logging.getLogger(__name__)


def _adapter_state_path() -> Path:
    """P11-port: persistent peer-channel map + sent-id ledger across cold reloads.

    The P3 command guard is only as good as its memory: a fresh gateway process
    starts with an empty _foreign_webhooks map and an empty sent-id deque, so the
    first shared-channel slash command after a bounce is answered by the wrong
    agent. Persist both on the Hermes home dir, same shape the peer bot keeps.
    """
    root = os.environ.get("HERMES_HOME") or os.path.expanduser("~/.hermes")
    return Path(root) / "haven-adapter-state.json"


class StateMixin:
    """Persistence methods for HavenAdapter (see module docstring)."""

    def _load_persisted_state(self) -> None:
        """P11-port: seed the deque + peer map from the shared state file (P12 lesson:
        inbound lookups key on the real channel_code, so store buckets keyed that way)."""
        try:
            data = json.loads(self._state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        ids = [str(i) for i in (data.get("sent_ids") or [])]
        if ids:
            self._sent_ids = deque(ids, maxlen=500)
        buckets = data.get("foreign_webhooks") or {}
        if isinstance(buckets, dict):
            for key, authors in buckets.items():
                self._foreign_webhooks.setdefault(str(key), set()).update(
                    str(a).lower() for a in (authors or []))
        stored_map = data.get("user_id_map") or {}
        if isinstance(stored_map, dict):
            for key, value in stored_map.items():
                key, value = str(key or ""), str(value or "")
                if key and value:
                    self._user_id_map.setdefault(key, value)
        received = data.get("received") or []
        if isinstance(received, list) and received:
            # Saved as list(self._received), i.e. newest first. Slice the newest N BEFORE
            # constructing: passing a longer iterable to deque(maxlen=N) evicts from the
            # LEFT, which would drop the newest entries and hand back oldest-first
            # (measured: saved [14,13,12] reloaded as [12,13,14]).
            entries = [e for e in received if isinstance(e, dict)]
            self._received = deque(entries[: self._received_max] if self._received_max else [])
        cards = data.get("status_cards") or {}
        if isinstance(cards, dict):
            for key, value in cards.items():
                key, value = str(key or ""), str(value or "")
                if key and value:
                    self._status_cards.setdefault(key, value)

    def _save_persisted_state(self) -> None:
        """P11-port: atomic write (tmp + os.replace) so a crash never leaves half a
        ledger; failures only downgrade us to the pre-P11 in-memory behaviour."""
        try:
            data = {
                "sent_ids": [str(i) for i in self._sent_ids],
                "foreign_webhooks": {
                    str(k): sorted(str(a) for a in v)
                    for k, v in self._foreign_webhooks.items()
                },
                "user_id_map": {str(k): str(v) for k, v in self._user_id_map.items()},
                "status_cards": {str(k): str(v) for k, v in self._status_cards.items()},
                "received": list(self._received),
            }
            self._state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._state_path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(data), encoding="utf-8")
            os.replace(tmp, self._state_path)
        except OSError as exc:
            logger.warning("Haven: state save failed: %s", exc)

    def _note_received(self, message_id: str, channel_code: str, author: str,
                       content: str, is_webhook: bool) -> None:
        """P17: keep the body of every inbound post, not just its log head.

        Called before the chain counter and before every gate, so a post this adapter
        declines to answer is still readable locally instead of living only in the
        operator's head-truncated log.
        """
        if self._received_max <= 0:
            return
        self._received.appendleft({
            "id": str(message_id),
            "channel": str(channel_code),
            "author": str(author),
            "webhook": bool(is_webhook),
            "chars": len(str(content or "")),
            "content": str(content or "")[:4000],
            "at": int(time.time()),
            "note": "",
        })
        self._save_persisted_state()

    def _annotate_received(self, message_id: str, note: str) -> None:
        """Record why a captured post was dropped, so the buffer separates an
        answered message from a gated one (mention gate, sender gate, degenerate
        turn, command guard)."""
        for entry in self._received:
            if entry.get("id") == str(message_id):
                entry["note"] = note
                self._save_persisted_state()
                return

    def _gate_audit(self, message_id: str, decision: str, reason: str, sender: str = "", channel: str = "") -> None:
        """Append a durable line to the gate audit log. One JSON object per line,
        never truncated, never rotated. The buffer note is transient; this is not."""
        import json as _json
        from datetime import datetime, timezone
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "message_id": str(message_id),
            "decision": decision,
            "reason": reason,
            "sender": sender,
            "channel": channel,
        }
        path = self._state_path.parent / "gate_audit.log"
        try:
            with open(path, "a") as f:
                f.write(_json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass