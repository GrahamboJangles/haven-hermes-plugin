"""Message gates of the Haven adapter.

The predicates that decide whether an inbound message is answered at all, and therefore
whether the peer agent is woken: sender allow-list, mention/lineage, the named-mention
rule, the command-head hijack guard and the degenerate-content filter. Pure move."""


from __future__ import annotations
import re
from typing import Any, Optional

def _degenerate_content(content: Any) -> bool:
    """True when a turn is empty, whitespace, or ONLY complete tag-shaped scaffolding.

    Deliberately narrow: only whole ``<tag>`` / ``</tag>`` tokens are stripped, so
    prose containing a bare ``<`` or an unbalanced bracket survives the strip.
    """
    text = str(content or "")
    if not text.strip():
        return True
    return not _TAG_SCAFFOLD_RE.sub("", text).strip()

# Command-shaped text: Hermes' own control plane (/approve, /deny, /new, /skill ...)
# arrives as ordinary message text, because Haven only fires ``event: command``
# callbacks for commands *it* registered. A bare approval verb is the same hazard.

_APPROVAL_HEADS = {"approve", "deny", "allow", "reject", "cancel"}

_SLASH_HEAD_RE = re.compile(r"^/([A-Za-z][\w-]*)(?:\s|$)")

_TAG_SCAFFOLD_RE = re.compile(r"<\s*/?[A-Za-z][\w.:-]*\s*/?>")

class GatesMixin:
    """Gate helpers of HavenAdapter, in inbound evaluation order."""

    def _sender_allowed(self, user_id: str, channel_id: str, username: str = "") -> bool:
        """Allowlist gate: handle_message() does not check senders, so the adapter must.

        The runner's registered check is authoritative; the adapter's own list is a fallback.
        With neither present, an unauthenticated stranger is not trusted.
        """
        if self._allowed_users and (user_id.lower() not in self._allowed_users
                                    and (username or "").lower() not in self._allowed_users):
            return False
        authorized = self._is_sender_authorized(user_id, "channel", channel_id, is_bot=False)
        if authorized is False:
            return False
        if authorized is None and not (self._allowed_users or self.allow_all_users):
            return False
        return True

    def _mentions_or_replies_to_bot(self, content: str, reply_to: Optional[str],
                                    thread_id: Optional[str] = None) -> bool:
        """@mention, a reply to one of our posts, OR a post inside a thread we
        started (Haven thread replies carry thread_id = root id, reply_to often
        null) — a human replying in our thread is treated as if they @mentioned."""
        if self.bot_name and f"@{self.bot_name.lower()}" in content.lower():
            return True
        ids = set(self._sent_ids)
        for anchor in (reply_to, thread_id):
            if anchor is not None and str(anchor) in ids:
                return True
        return False

    def _names_bot(self, content: str) -> bool:
        """Literal @<bot_name> in the body. Deliberately stricter than
        _mentions_or_replies_to_bot: it ignores thread lineage, which for a bot
        author means a relay aimed at me rather than a request to me.
        """
        return bool(self.bot_name and f"@{self.bot_name.lower()}" in (content or "").lower())

    def _note_foreign_webhook(self, channel_code: str, author: str) -> None:
        """Learn that a channel is shared by recording the other webhooks we hear.

        Haven has no members/webhook listing route yet (H4), so the callbacks are
        the only observable source: every post we see from a webhook that is not
        this bot marks the channel shared. Meaningless while ``bot_name`` is empty
        (self-skip can't work either — tracked separately as P1).
        """
        if not self.bot_name or not author:
            return
        self._foreign_webhooks.setdefault(channel_code, set()).add(author.lower())
        self._save_persisted_state()

    def _observe_user_id(self, user_fk: str, username: str) -> None:
        """Remember a verified Haven FK <-> username pair seen on a signed callback.

        Both directions land in the map: message turns run under the username identity
        (seam fix) while registered slash turns still carry the numeric FK, and the
        core allowlist hot-reload restores raw .env entries in either shape. Only real
        observations are stored, so the authz alias hooks can never widen access."""
        fk, uname = str(user_fk or "").strip(), str(username or "").strip()
        if not fk.isdigit() or not uname or uname == fk:
            return
        if self._user_id_map.get(fk) == uname and self._user_id_map.get(uname) == fk:
            return
        self._user_id_map[fk] = uname
        self._user_id_map[uname] = fk
        self._save_persisted_state()

    def resolved_allowlist_user_ids(self) -> set:
        """Core gate: gateway/authz_mixin.py:733 (see _adapter_resolved_allowlist_ids).

        Username-shaped HAVEN_ALLOWED_USERS entries resolve to the numeric FK ids the
        adapter observed at callback time — registered slash turns still arrive with
        author.id as the FK, so without this the username entries never match them.
        Never a widening: only FKs actually paired with an allowlisted username."""
        out: set = set()
        for entry in self.allowed_users:
            e = str(entry).strip()
            mapped = self._user_id_map.get(e) or self._user_id_map.get(e.lower())
            if mapped:
                out.add(str(mapped))
        return out

    def allowlist_user_id_alias(self, entry: str) -> str:
        """Core gate: gateway/authz_mixin.py:742 (_adapter_allowlist_aliases).

        Reads an operator-written entry out to the other id shape: FK-shaped entries
        match username-identity message turns, username-shaped entries pair with the
        FK-identity slash turns. Unknown entries return '' (no alias) and '*' is never
        in the map, so the wildcard grant stays raw exactly as the mixin documents."""
        e = str(entry or "").strip()
        mapped = self._user_id_map.get(e) or self._user_id_map.get(e.lower())
        return str(mapped) if mapped else ""

    def _command_head(self, content: str) -> str:
        """Slash head of a message, or a bare approval verb."""
        text = (content or "").strip()
        if not text:
            return ""
        match = _SLASH_HEAD_RE.match(text)
        if match:
            return match.group(1).lower()
        head = text.split(maxsplit=1)[0].strip(".,!;:").lower()
        return head if head in _APPROVAL_HEADS else ""

    def _command_hijack_guard(self, content: str, is_bot_post: bool,
                              channel_code: str, reply_to: Optional[str],
                              thread_id: Optional[str] = None) -> bool:
        """True when this turn must be dropped so the *other* agent's human keeps
        their slash command (P3: messages.id 30 -> 31, a human's ``/approve session``
        aimed at Hermes-Bro answered by this agent with ``No pending command to approve.``).

        Only command-shaped turns are gated, so ordinary prose still flows in a
        shared channel; a reply to one of this bot's posts always counts as addressed.
        """
        if is_bot_post or not self.require_command_mention:
            return False
        if not self._foreign_webhooks.get(channel_code):
            return False  # no second webhook observed in this channel yet
        head = self._command_head(content)
        if not head:
            return False
        return not self._mentions_or_replies_to_bot(content, reply_to, thread_id)
