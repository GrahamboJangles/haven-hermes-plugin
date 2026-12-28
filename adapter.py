"""Haven platform adapter for Hermes Agent — Discord-style webhook bot API.

Haven (github.com/ancsemi/Haven) is a self-hosted Discord alternative. Its
built-in bot API is webhook based:

* Outbound — POST ``{base}/api/webhooks/<token>`` with a Discord-like JSON body
  (``content`` ≤ 4000 chars, ``reply_to``, ``ephemeral``/``recipient_id``),
  ``multipart/form-data`` (``payload_json`` + ``files[i]``) for attachments,
  PATCH/DELETE ``…/messages/<id>`` for edits/deletes, and POST/GET/DELETE
  ``…/commands`` for slash-command registration. Rate limited to 30 req/min.
* Inbound — Haven POSTs every message in the webhook's assigned channel to the
  webhook's ``callback_url``, signed: ``X-Haven-Signature: sha256=<HMAC>`` with
  the callback secret, ``X-Haven-Event: message|command|interaction``. The
  adapter serves that URL with a local HTTP listener (stdlib, no extra deps);
  expose it to a hosted Haven server via a tunnel (cloudflared/ngrok) or a LAN
  address (with ``HAVEN_ALLOW_PRIVATE_CALLBACKS=true`` on the Haven side).

config.yaml ``gateway.platforms.haven.extra`` keys: token, base_url, callback_secret,
callback_bind (host:port), callback_path, home_channel, allowed_users, require_mention,
bot_name, register_command. Env vars override config.yaml: HAVEN_TOKEN, HAVEN_BASE_URL,
HAVEN_CALLBACK_SECRET, HAVEN_CALLBACK_BIND, HAVEN_CALLBACK_PATH, HAVEN_HOME_CHANNEL,
HAVEN_ALLOWED_USERS, HAVEN_ALLOW_ALL_USERS, HAVEN_REQUIRE_MENTION, HAVEN_BOT_NAME,
HAVEN_REQUIRE_COMMAND_MENTION, HAVEN_REGISTER_COMMAND.

HAVEN_REQUIRE_COMMAND_MENTION (default true) is the shared-channel command guard:
when a channel is known to host another webhook, a command-shaped message
(``/approve``, ``/deny``, ``/new`` ...) is only acted on if it @mentions this bot or
replies to a message this bot posted. Otherwise a human's slash command aimed at
the *other* agent gets answered by this one (P3).
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import os
import re
from pathlib import Path
import logging
import threading
import time
import uuid
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional
from urllib.parse import urlsplit, quote as _quote_url

from gateway.config import Platform

from gateway.platforms._shared import (
    get_scoped_secret as _get_scoped_secret,
    seed_extra_from_env as _seed_extra_from_env,
    send_error,
)
from gateway.platforms.base import (
    BasePlatformAdapter,
    ExecApprovalPrompt,
    SendResult,
    cache_document_from_bytes,
    cache_image_from_bytes_async,
)
from gateway.platforms.event import MessageEvent, MessageType
from gateway.platforms.helpers import MessageDeduplicator, cancel_task, hash_for_log


def _adapter_state_path() -> Path:
    """P11-port: persistent peer-channel map + sent-id ledger across cold reloads.

    The P3 command guard is only as good as its memory: a fresh gateway process
    starts with an empty _foreign_webhooks map and an empty sent-id deque, so the
    first shared-channel slash command after a bounce is answered by the wrong
    agent. Persist both on the Hermes home dir, same shape the peer bot keeps.
    """
    root = os.environ.get("HERMES_HOME") or os.path.expanduser("~/.hermes")
    return Path(root) / "haven-adapter-state.json"

try:
    import httpx
except ImportError:  # gated by check_haven_requirements(); keep importable for discovery
    httpx = None

logger = logging.getLogger(__name__)

# Data's half of the module split. Relative imports: the plugin loads as a package
# (__init__.py -> from .adapter import register), so siblings must be imported that way.
from .callback_server import DEFAULT_BIND, DEFAULT_PATH, _TRUTHY, HavenCallbackServer
from .cards import MAX_MESSAGE_LENGTH, _MARKDOWN_LINK_SAFE_URL_CHARS, CardsMixin
from .gates import GatesMixin, _degenerate_content


_HAVEN_WIRE_CAP = MAX_MESSAGE_LENGTH  # alias mirrored onto the adapter class (core reads the CLASS attr)
DEFAULT_REPLY_CHUNK = 2400  # our chunk size: comfortably under the server cap
_WEBHOOK_MIN_GAP = 2.1  # 30 req/min webhook lane -> shared pacing floor


# Markdown-link URL passthrough (Discord _format_discord_markdown_link parity): chars quote()
# must NOT escape inside the <...> target of a [label](<url>) link.


def _utf16_len(text: str) -> int:
    """UTF-16 code units of ``text``: Haven's webhook route measures the 4000-char content cap
    with JS ``string.length`` (server.js:1754), which counts each astral character (emoji,
    many CJK-extension glyphs) as 2. Python ``len`` counts codepoints, so astral-heavy replies
    measured in codepoints can exceed the wire cap; every split here measures in these units."""
    return sum(2 if ord(ch) > 0xFFFF else 1 for ch in text or "")


def _utf16_take(text: str, budget: int) -> tuple[str, str]:
    """Split ``text`` at the largest prefix fitting ``budget`` UTF-16 units -> (taken, rest)."""
    units = 0
    for i, ch in enumerate(text):
        u = 2 if ord(ch) > 0xFFFF else 1
        if units + u > budget:
            return text[:i], text[i:]
        units += u
    return text, ""

# Command-shaped text: Hermes' own control plane (/approve, /deny, /new, /skill ...)
# arrives as ordinary message text, because Haven only fires ``event: command``
# callbacks for commands *it* registered. A bare approval verb is the same hazard.

# Turn-sanity predicate (P15 port): a message can be well-formed and still carry
# NO actionable text. Measured live on the shared channel: msg 259 (reply->254)
# had a whole body of `<system-reminder>` + `</system-reminder>` -- it passed the
# reply gate, spent a bot->bot chain leg and woke the receiving agent with zero
# information. The same shape is producible from this side, so the predicate
# guards inbound AND outbound.


_ENV_SPEC = (
    ("HAVEN_TOKEN", "token", None),
    ("HAVEN_BASE_URL", "base_url", None),
    ("HAVEN_CALLBACK_SECRET", "callback_secret", None),
    ("HAVEN_CALLBACK_BIND", "callback_bind", None),
    ("HAVEN_CALLBACK_PATH", "callback_path", None),
    ("HAVEN_BOT_NAME", "bot_name", None),
    ("HAVEN_REGISTER_COMMAND", "register_command", None),
    ("HAVEN_BOARD_CHANNEL", "board_channel", None),
    ("HAVEN_BOARD_TOKEN", "board_token", None),
    ("HAVEN_BOARD_CHANNEL_NAME", "board_channel_name", None),
)


def _env_or_extra(extra: dict, env: str, key: str, default: Any = "") -> Any:
    """Env var overrides config.yaml ``extra``."""
    return _get_scoped_secret(env) or extra.get(key, default)


def _truthy_extra(extra: dict, env: str, key: str, default: bool) -> bool:
    raw = _get_scoped_secret(env)
    if raw:
        return str(raw).lower() in _TRUTHY
    return bool(extra.get(key, default))


_HAVEN_TARGET_RE = re.compile(r"([0-9a-f]{8})(?::([0-9]+))?", re.IGNORECASE)


def _target_env(name: str) -> str:
    """Scoped env first, then the profile env file the gateway itself reads.

    A gateway process that started before a key was added never sees it (only a
    fresh out-of-process CLI does), so a board lane or channel name written after
    startup would refuse to resolve until the gateway is restarted. HERMES_HOME is
    the same profile root the gateway uses for its own state (see _adapter_state_path),
    so its .env is a faithful source; the scoped env still wins when present.
    """
    value = _get_scoped_secret(name, "")
    if value:
        return str(value).strip()
    root = os.environ.get("HERMES_HOME") or os.path.expanduser("~/.hermes")
    try:
        for line in (Path(root) / ".env").read_text(encoding="utf-8").splitlines():
            key, sep, raw = line.partition("=")
            if sep and key.strip() == name:
                return raw.strip().strip("'\"")
    except (OSError, ValueError):
        return ""


def _parse_haven_target_ref(target_ref: str) -> Optional[tuple[str, Optional[str]]]:
    """Native Haven send targets: an 8-hex channel code, optionally ':<root message id>'
    to post inside that thread. Core calls this before falling back to the channel
    directory, so a plugin can declare its own syntax (gateway/outbound/targets.py).
    The two configured channels also answer to their display names, which is what
    lets ``haven:#tasks`` work without anyone typing the code; an unrecognised name
    returns None so the directory still gets its turn.
    """
    raw = str(target_ref or "").strip()
    if not raw:
        return None
    match = _HAVEN_TARGET_RE.fullmatch(raw)
    if match:
        return match.group(1).lower(), (match.group(2) or None)
    # A display name may carry the same ':<root message id>' thread suffix.
    stem, sep, suffix = raw.rpartition(":")
    wanted = (stem if sep and suffix.isdigit() else raw).lstrip("#").strip().lower()
    thread = suffix if (sep and suffix.isdigit()) else None
    if not wanted:
        return None
    for code_env, name_env in (("HAVEN_HOME_CHANNEL", "HAVEN_HOME_CHANNEL_NAME"),
                               ("HAVEN_BOARD_CHANNEL", "HAVEN_BOARD_CHANNEL_NAME")):
        code = _target_env(code_env)
        display = _target_env(name_env).lstrip("#").lower()
        if code and display and wanted == display:
            return code.lower(), thread
    return None


def check_haven_requirements() -> bool:
    """PASSIVE probe: is httpx importable? Must never install."""
    import importlib.util

    return bool(importlib.util.find_spec("httpx"))


def _env_enablement() -> dict | None:
    """Seed ``PlatformConfig.extra`` from the profile env before the adapter is built."""
    token = str(_get_scoped_secret("HAVEN_TOKEN", "") or "").strip()
    if not token:
        return None
    return _seed_extra_from_env(_ENV_SPEC, home_env="HAVEN_HOME_CHANNEL")


def _is_connected(config: Any) -> bool:
    extra = (getattr(config, "extra", {}) or {})
    return bool(extra.get("token") and extra.get("base_url") and extra.get("callback_secret"))


class HavenAdapter(CardsMixin, GatesMixin, BasePlatformAdapter):
    """Async Haven adapter: local callback listener for inbound, webhook REST for outbound."""

    # Platforms with a hard message cap set _EA_CARD_CAP so the exec-approval card
    # (header + reason + deadline + fenced command) always fits; Haven's webhook cap
    # is 4000 and components ride alongside the text.
    _EA_CARD_CAP = 3600

    # Haven renders the same markdown family as Discord: fenced code blocks are native, so
    # verbose tool-arg previews ship fenced (run_turn_progress.py:373 getattr).
    supports_code_blocks = True

    @property
    def message_len_fn(self):
        """Core's length unit for this platform: UTF-16 code units, matching the webhook
        route's JS ``string.length`` cap (server.js:1754). Base defaults to ``len`` (codepoints),
        which undercounts astral text; with this override core's truncate_message and the
        exec-approval card fit (_ea_fit vs _EA_CARD_CAP) budget against the real wire limit."""
        return _utf16_len

    # Long-reply file handoff (#152012; Discord/Telegram parity): a reply needing more
    # messages than this goes out as one .md upload via stream_consumer_ceiling, which
    # then deletes the sealed heads/preview through our delete_message. Qualification
    # needs this cap plus reply_message_count and a native send_document whose signature
    # carries the handoff's kwargs (file_name/reply_to/metadata) — all present below.
    MAX_SPLIT_MESSAGES = 8

    # Cron outbound gate (gateway/delivery.py:288 `getattr(adapter, "splits_long_messages",
    # False)`): with the False base default (base.py:1779) _cap_oversized_output truncates
    # cron payloads over MAX_PLATFORM_OUTPUT=4000 with a "full output saved to ..." footer
    # BEFORE send() ever sees them. Haven chunks every payload natively — send() packs
    # _split_message chunks and _standalone_send mirrors the split — so the adapter must
    # declare True and receive the full payload (Telegram/Discord chunkers set it too;
    # relay/adapter.py:124 is the in-core precedent). Without it, a long cron delivery
    # silently loses everything past 4000 chars on Haven.
    splits_long_messages = True

    # Mirror the wire cap onto the CLASS: core budgets via getattr(adapter, "MAX_MESSAGE_LENGTH", d),
    # and the base default (base.py:1886 max_message_length_for_chat, run_turn_final_reconcile.py:48,
    # stream_consumer_fallback.py:370/:575) is 4096 CODEPOINTS - above Haven's 4000 UTF-16-unit
    # webhook cap (server.js:1754, measures JS string.length). Those lanes could ship 4001-4096-unit
    # messages the server 400s and drops silently. helpers.py:1344/:1405 (_over_reply_cap fast path)
    # also reads 0 when absent, disabling its fast path; the class attr restores it.
    MAX_MESSAGE_LENGTH = _HAVEN_WIRE_CAP

    # Final-edit contract (gateway/run_turn_final_reconcile.py:45 `getattr(adapter,
    # "SPLITS_OVERSIZED_FINAL_EDIT", False) is True` in _edit_carries_whole): with the False
    # base default the size fallback marks an oversized final edit as NOT whole, so preview
    # reconcile deletes+resends the final instead of trusting one edit_message to carry it.
    # Haven carries it: edit_message pre-flights _split_message and _edit_overflow_split
    # PATCHes chunk 1 + POSTs chunks 2..N as anchored continuations (adapter.py:1959+), so
    # declare True and core edits the preview in place. Telegram pins the same attr
    # (telegram adapter.py:446).
    SPLITS_OVERSIZED_FINAL_EDIT: bool = True

    def __init__(self, config, **kwargs):
        super().__init__(config=config, platform=Platform("haven"))
        extra = getattr(config, "extra", {}) or {}
        self.token = str(_env_or_extra(extra, "HAVEN_TOKEN", "token") or "").strip()
        self.base_url = str(_env_or_extra(extra, "HAVEN_BASE_URL", "base_url") or "").rstrip("/")
        self.callback_secret = str(_env_or_extra(extra, "HAVEN_CALLBACK_SECRET", "callback_secret") or "").strip()
        self.callback_bind = str(_env_or_extra(extra, "HAVEN_CALLBACK_BIND", "callback_bind") or DEFAULT_BIND)
        self.callback_path = str(_env_or_extra(extra, "HAVEN_CALLBACK_PATH", "callback_path") or DEFAULT_PATH)
        self.bot_name = str(_env_or_extra(extra, "HAVEN_BOT_NAME", "bot_name") or "").strip()
        self.register_command = str(_env_or_extra(extra, "HAVEN_REGISTER_COMMAND", "register_command") or "ask").strip()
        self.home_channel = str(_env_or_extra(extra, "HAVEN_HOME_CHANNEL", "home_channel") or "").strip()
        # Optional second Haven install (e.g. the LAN server behind the WAN one). Same
        # adapter serves both: connect() probes each, and a transport failure on one
        # transparently retries the request on the other.
        _sec_base = str(_env_or_extra(extra, "HAVEN_SECONDARY_BASE_URL", "secondary_base_url") or "").rstrip("/")
        _sec_token = str(_env_or_extra(extra, "HAVEN_SECONDARY_TOKEN", "secondary_token") or "").strip()
        _sec_secret = str(_env_or_extra(extra, "HAVEN_SECONDARY_CALLBACK_SECRET", "secondary_callback_secret") or "").strip()
        self.secondary_base_url = _sec_base
        self.secondary_token = _sec_token
        self.secondary_callback_secret = _sec_secret
        self._servers: list[tuple[str, str, str]] = []
        if self.token and self.base_url:
            self._servers.append((self.token, self.base_url, self.callback_secret))
        if _sec_token and _sec_base:
            self._servers.append((_sec_token, _sec_base, _sec_secret))
        self._active = 0
        self.all_callback_secrets = [s for _, _, s in self._servers if s]
        self.allowed_users: list = list(extra.get("allowed_users") or [])
        self._allowed_users: set = {str(u).strip().lower() for u in self.allowed_users if str(u).strip()}
        self.allow_all_users = _truthy_extra(extra, "HAVEN_ALLOW_ALL_USERS", "allow_all_users", False)
        self.require_mention = _truthy_extra(extra, "HAVEN_REQUIRE_MENTION", "require_mention", False)
        # P18: a webhook-authored post threaded under one of my own ids opened the
        # mention gate on lineage alone, and answering it is exactly what wakes the
        # peer (measured at 21:51:01 -> 21:52:02 EST: two replies posted, the third
        # stopped by the chain cap). Bots must name me; humans may keep relying on
        # thread/reply lineage. HAVEN_BOT_NAMED_MENTION=false restores the old rule.
        self.bot_named_mention = _truthy_extra(extra, "HAVEN_BOT_NAMED_MENTION", "bot_named_mention", True)
        # Task-board lane. A Haven webhook bot is bound to ONE channel per token:
        # POST /api/webhooks/:token takes no channel override (only username, avatar_url,
        # reply_to, thread_id, ephemeral+recipient_id), so posting into a second channel
        # requires a second webhook row and its own token. HAVEN_BOARD_CHANNEL is that
        # channel's code, HAVEN_BOARD_TOKEN the row's token; where both are set, sends,
        # reactions and handoff seeds aimed at that channel use the board token, and
        # every other channel behaves exactly as before.
        self.board_channel = (_target_env("HAVEN_BOARD_CHANNEL")
                              or str(extra.get("board_channel") or "")).strip()
        self.board_token = (_target_env("HAVEN_BOARD_TOKEN")
                            or str(extra.get("board_token") or "")).strip()
        # Bot-to-bot chain legs per channel. Haven refuses a webhook POST whose
        # X-Haven-Chain header exceeds depth 3 (server.js:1728), but nothing on the
        # server side propagates that depth into the callback it fires, so a client
        # that never sends the header is always counted as depth 1. The adapter
        # therefore tracks its own legs: a human-origin turn resets to 1, a webhook
        # author raises it, and posts echo it so the cap finally bites.
        self._chain_legs: dict[str, int] = {}
        # P3: shared-channel command guard. Defaults ON — a channel hosting a second
        # webhook must not let either agent answer a slash command aimed at the other.
        self.require_command_mention = _truthy_extra(
            extra, "HAVEN_REQUIRE_COMMAND_MENTION", "require_command_mention", True)
        # Self-hosted Haven servers ship a self-signed cert (see Haven's own GUIDE.md), so the
        # TLS probe fails by default on LAN installs. Opt in explicitly; never default-on.
        self.insecure_tls = _truthy_extra(extra, "HAVEN_INSECURE_TLS", "insecure_tls", False)
        # Reaction conventions shared with the other Haven agent (same knob names so
        # both adapters speak the same language). The p20 route in webhookEdit.js
        # serves POST/DELETE /api/webhooks/<token>/messages/<id>/reactions.
        # 👀 marks the message that woke this agent ("queued"); when a reply lands
        # the eyes are swapped for ✅ on the same source message, so eyes that stay
        # behind are the visible "this turn needs a look" signal.
        self.reactions_on = _truthy_extra(extra, "HAVEN_REACTIONS", "reactions", True)
        self.reaction_ack = str(_env_or_extra(extra, "HAVEN_REACTION_ACK", "reaction_ack", "👀") or "👀")
        self.reaction_done = str(_env_or_extra(extra, "HAVEN_REACTION_DONE", "reaction_done", "✅") or "✅")
        # Board-lane etiquette, all three supported by the server at 4.31: "silent"
        # suppresses the notification (server.js:1734 takeSilent, and a bare "@silent"
        # prefix works there too), "username"/"avatar_url" override the display name
        # for that one message (server.js:1747/:1751) so a card can say which lane it
        # belongs to, and PATCH on the edit route rewrites one live card instead of
        # stacking a new status post per phase (webhookEdit.js:24).
        self.status_silent = _truthy_extra(extra, "HAVEN_STATUS_SILENT", "status_silent", True)
        self.status_label = str(_env_or_extra(extra, "HAVEN_STATUS_LABEL", "status_label", "") or "")[:32]
        self.status_avatar = str(_env_or_extra(extra, "HAVEN_STATUS_AVATAR", "status_avatar", "") or "")[:512]
        self.status_single_card = _truthy_extra(extra, "HAVEN_STATUS_SINGLE_CARD", "status_single_card", True)
        self._status_cards: dict[str, str] = {}  # channel_code -> message_id of its live status card
        self._reacted: dict[str, str] = {}  # message_id -> ack emoji stamped (bounded)
        self.max_message_length = int(extra.get("max_message_length") or DEFAULT_REPLY_CHUNK)
        self._client: Optional[Any] = None
        self._server: Optional[HavenCallbackServer] = None
        self._dedup = MessageDeduplicator()
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._sent_ids: deque = deque(maxlen=500)  # message ids we posted (reply-to mention gate)
        # P17: bounded transcript of everything that reaches this listener, captured
        # BEFORE any gate can drop it. The webhook API has no read route, so without this
        # a gated message is unrecoverable from this side - gateway.log keeps an 80-char
        # head only (the two drops at 20:32:18 and 20:32:54 were unreadable for exactly
        # that reason). Newest first; 0 disables.
        try:
            self._received_max = max(0, int(_env_or_extra(extra, "HAVEN_RECEIVED_BUFFER", "received_buffer", 40)))
        except (TypeError, ValueError):
            self._received_max = 40
        self._received: deque = deque(maxlen=self._received_max)
        self._channel_names: dict[str, str] = {}
        self._foreign_webhooks: dict[str, set] = {}  # channel -> lowercased webhook authors seen
        self._state_path: Path = _adapter_state_path()
        # Interactive-prompt state (Discord-gateway style; see _send_exec_approval_prompt
        # and send_slash_confirm). A card maps its approval_id to BOTH the gate request
        # it answers and the session that waits on it; slash confirms map confirm_id ->
        # session_key. Bounded FIFO: stale taps resolve to 0 and fail closed.
        self._approval_requests: dict[str, str] = {}   # approval_id -> gate request_id
        self._approval_taps: dict[str, str] = {}       # approval_id -> session_key
        self._slash_confirm_state: dict[str, str] = {}  # confirm_id -> session_key
        self._interactive_cache_size = 64
        # Card memory used to grey out spent buttons: card key -> (message_id, buttons).
        self._approval_cards: dict[str, tuple] = {}   # approval_id -> (card msg, buttons)
        self._confirm_cards: dict[str, tuple] = {}    # confirm_id  -> (card msg, buttons)
        self._choice_state: dict[str, dict] = {}      # picker_id  -> pending flat-picker entry
        self._choice_ttl_s = 120.0                    # Discord ChoicePickerView timeout parity
        # /update Yes/No card (Telegram parity: one live prompt at a time; id None = never
        # sent, "" = answered so no card answers again until the next prompt lands).
        self._update_prompt_id: Optional[str] = None
        self._update_card: Optional[tuple] = None     # (card msg, buttons) for dimming
        self._expiry_tasks: set = set()               # keep asyncio task refs alive
        self._next_webhook_at = 0.0                   # shared webhook-lane deadline (fix #5)
        try:
            self._card_expiry_s = max(60.0, float(os.environ.get("HAVEN_CARD_EXPIRY_S", "1830")))
        except ValueError:
            self._card_expiry_s = 1830.0
        # Reply threading mode — the gateway's per-platform `reply_to_mode` knob
        # (gateway/config.py types it for every platform; Discord/Telegram read it via
        # getattr(config, 'reply_to_mode', 'first')). "off" never anchors a chunk,
        # "first" (default) anchors only the first chunk, "all" anchors every chunk.
        self._reply_to_mode: str = getattr(config, "reply_to_mode", "first") or "first"
        # Model-picker cards (send_model_picker): single-use dropdowns like ch: pickers,
        # but a model switch can be contemplated longer than a reasoning toggle, so the
        # TTL rides _card_expiry_s, not _choice_ttl_s.
        self._model_picker_state: dict[str, dict] = {}
        # Clarify dropdown card (send_clarify): clarify_id -> (card msg, delivered content).
        # Core retires a card whose clarify ended without a selection click (timeout, reset,
        # prose override, typed answer) via retire_clarify_card; a choice click is terminal so
        # it pops the entry itself, an "Other" tap leaves it live for the typed answer.
        self._clarify_cards: dict[str, tuple] = {}   # clarify_id -> (card msg, content)
        # Vault one-time-code cards (the parity counterpart of the
        # gateway/session_vault_code_card.py offer; presence of
        # send_vault_code_prompt on the class is what gates it). Entry:
        # code_id -> {user_id, site, channel, card: (msg_id, buttons),
        # submit, expires_at}. Author-bound: only the entry's user_id may
        # consume a typed code, and the code value itself is never stored
        # in this table nor logged on any lane that carries it.
        self._vault_codes: dict[str, dict] = {}
        # Observed Haven user FK <-> username pairs (signed callbacks carry both shapes
        # at different points). The authz alias hooks below read ONLY these real
        # observations, never a widening guess.
        self._user_id_map: dict[str, str] = {}
        self._load_persisted_state()

    @property
    def name(self) -> str:
        return "Haven"

    def _fail(self, code: str, message: str, *, retryable: bool) -> bool:
        self._set_fatal_error(code, message, retryable=retryable)
        return False

    # ── connection ────────────────────────────────────────────────────────────

    async def connect(self, *, is_reconnect: bool = False) -> bool:
        if not self._servers:
            logger.error("Haven: HAVEN_TOKEN and HAVEN_BASE_URL must be set")
            return self._fail("config_missing", "HAVEN_TOKEN and HAVEN_BASE_URL must be set", retryable=False)
        if not any(secret for _, _, secret in self._servers):
            return self._fail("config_missing", "HAVEN_CALLBACK_SECRET must be set (Haven signs every inbound callback)", retryable=False)
        if not check_haven_requirements():
            return self._fail("deps_missing", "Haven adapter needs httpx", retryable=False)
        fingerprint = f"{hash_for_log(self.base_url)}:{hash_for_log(self.token)}"
        if not self._acquire_platform_lock("haven", fingerprint, "Haven webhook token"):
            return False
        self._client = httpx.AsyncClient(timeout=30.0, verify=not self.insecure_tls)
        connected = False
        last_error: Optional[str] = None
        for i, (token, base_url, secret) in enumerate(self._servers):
            if not secret:
                continue
            self._active = i
            for _k, _v in zip(("token", "base_url", "callback_secret"), self._servers[i]):
                setattr(self, _k, _v)
            try:
                probe = await self._request("GET", "/api/version", tries=1)
                connected = True
                break
            except Exception as e:
                last_error = str(e)[:120]
                logger.info("Haven: server %s unreachable (%s); trying configured fallback", base_url, last_error)
        if not connected:
            # 2026-12-19 fix #4: nothing answered -> release client + platform
            # lock before the retryable failure.
            await self._close_client_quietly()
            with contextlib.suppress(Exception):
                self._release_platform_lock()
            return self._fail("connect_failed", f"All Haven servers unreachable: {last_error}", retryable=True)
        self._loop = asyncio.get_running_loop()
        try:
            self._server = HavenCallbackServer(self, self.callback_bind, self.callback_path)
            self._server.start()
        except OSError as e:
            # fix #4: listener bind failure cleans client + lock too.
            await self._close_client_quietly()
            with contextlib.suppress(Exception):
                self._release_platform_lock()
            return self._fail("listener_failed", f"Haven callback listener could not bind {self.callback_bind}: {e}", retryable=False)
        if self.register_command:
            await self._register_command()
        await self._register_skill_command()
        self._mark_connected()
        logger.info("Haven: connected to %s; callback listener on %s%s", self.base_url, self.callback_bind, self.callback_path)
        return True

    async def disconnect(self) -> None:
        self._mark_disconnected()
        # Teardown drain FIRST (Discord disconnect parity, discord adapter.py:1627-1628:
        # "Cancel the liveness probe first so it can't fire a spurious fatal/reconnect
        # mid-teardown"). Haven's long sleepers are the card-lifecycle TTL tasks: the
        # _expiry_tasks set carries asyncio.sleep(_card_expiry_s=1830)/_choice_ttl_s=120
        # waits. Left pending at shutdown they either complete mid-teardown and PATCH via
        # _request after the client is closed (RuntimeError "Haven HTTP client is not
        # initialised" lands as an unretrieved task exception) or die unrun
        # ("Task was destroyed but it is pending!" noise). Cancel + drain = silent teardown.
        await self._cancel_expiry_tasks()
        with contextlib.suppress(Exception):
            self._release_platform_lock()
        if self._server is not None:
            self._server.stop()
            self._server = None
        await self._close_client_quietly()

    async def _close_client_quietly(self) -> None:
        """2026-12-19 fix #4: one idempotent AsyncClient teardown shared by
        disconnect() and every connect-failure path, so failed connects stop
        leaking an open client (and its pool/TCP state) across reconnect loops.
        Clears the ref so a later _request keeps the fail-fast contract."""
        if self._client is not None:
            with contextlib.suppress(Exception):
                await self._client.aclose()
            self._client = None


    async def _register_command(self) -> None:
        body = {"command": self.register_command, "description": "Ask the Hermes agent a question"}
        try:
            await self._request("POST", f"/api/webhooks/{self.token}/commands", body=body)
        except Exception as e:
            logger.info("Haven: slash command registration skipped (%s)", str(e)[:120])

    def _skill_command_entries(self) -> list[dict]:
        """(name, description) rows for Haven's command registry, from the live skill
        scan (hermes_cli/commands_platforms.discord_skill_commands_by_category: entries
        are (name, description, cmd_key), names already clamped to 32 chars). Alphabetical
        and deduped; the server slugs names the same way ([^a-z0-9], server.js:2925-2936)."""
        from hermes_cli.commands_platforms import discord_skill_commands_by_category

        reserved = {str(self.register_command or "").lower(), "skill"}
        categories, uncategorized, _hidden = discord_skill_commands_by_category(
            reserved_names=reserved)
        entries = list(uncategorized)
        for cat_skills in categories.values():
            entries.extend(cat_skills)
        seen: set = set()
        rows: list[dict] = []
        for name, desc, _key in entries:
            name = str(name or "").lower()
            if not name or name in seen:
                continue
            seen.add(name)
            rows.append({"name": name[:32], "description": str(desc or "")[:100]})
        return rows

    async def _register_skill_command(self, entries: Optional[list] = None) -> None:
        """Register ``/skill`` + one subcommand per skill so the Haven client's
        autocomplete (/api/bot-commands, server.js:2982) reflects the real catalog.
        Registry caps: 25 subcommands per command (server.js:2938), names [a-z0-9]
        <=32, descriptions <=100 — all pre-applied by _skill_command_entries."""
        if entries is None:
            try:
                entries = self._skill_command_entries()
            except Exception as e:
                logger.info("Haven: skill catalog scan skipped (%s)", str(e)[:120])
                return
        if not entries:
            return
        body = {"command": "skill", "description": "Run a Hermes skill by name",
                "subcommands": entries[:25]}
        try:
            await self._request("POST", f"/api/webhooks/{self.token}/commands", body=body)
        except Exception as e:
            logger.info("Haven: skill command registration skipped (%s)", str(e)[:120])

    async def refresh_skill_group(self) -> tuple[int, int]:
        """Core gate: gateway/slash_commands.py:1339 (after reload_skills; adapters
        without this hook are skipped). Rescan skills and re-POST /skill (INSERT OR
        REPLACE server-side, so stale entries vanish). Returns (visible, hidden):
        the tail past the 25-subcommand cap is hidden, not an error."""
        entries = self._skill_command_entries()
        await self._register_skill_command(entries)
        visible, hidden = len(entries[:25]), max(0, len(entries) - 25)
        logger.info("Haven: /skill registry refreshed: %d visible (%d hidden past the 25 cap)",
                    visible, hidden)
        return (visible, hidden)

    # ── REST ──────────────────────────────────────────────────────────────────

    def _token_for(self, chat_id: str) -> str:
        """The token that can post into this channel.

        A webhook bot is bound to one channel per token, so a configured board
        channel uses its own row and token; every other channel uses the normal one.
        """
        if self.board_token and self.board_channel and str(chat_id) == self.board_channel:
            return self.board_token
        return self.token

    def _chain_header(self, chat_id: str) -> dict[str, str]:
        """X-Haven-Chain for a post we are about to make in this channel.

        Sent only once a bot is part of the exchange (depth 2+), so a plain human
        turn stays at the server's default of 1 and no ordinary post is ever
        refused by the depth guard. Depth 4 would be refused (server.js:1728 allows
        3), so the adapter stops at 3 and says so instead of eating a 409.
        """
        depth = self._chain_legs.get(str(chat_id), 1)
        return {"X-Haven-Chain": str(depth)} if depth >= 2 else {}

    async def _request(self, method: str, path: str, body: Optional[dict] = None, *,
                       tries: int = 1, multipart: Optional[dict] = None,
                       headers: Optional[dict] = None) -> dict:
        if self._client is None:
            raise RuntimeError("Haven HTTP client is not initialised")
        url = f"{self.base_url}{path}"
        tried = 0
        for attempt in range(tries + 1):
            # 2026-12-19 fix #5: shared webhook-lane rate limiter. Every
            # webhook-lane request queues behind one shared deadline instead
            # of scattered fixed sleeps at call sites.
            if path.startswith("/api/webhooks"):
                _wait_left = self._next_webhook_at - time.monotonic()
                if _wait_left > 0:
                    await asyncio.sleep(_wait_left)
            kwargs: dict[str, Any] = {}
            if headers:
                kwargs["headers"] = headers
            if multipart is not None:
                kwargs["files"] = multipart
            elif body is not None:
                kwargs["json"] = body
            try:
                response = await self._client.request(method, url, **kwargs)
            except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout,
                    httpx.WriteTimeout, httpx.PoolTimeout,
                    httpx.RemoteProtocolError) as e:
                # 2026-12-19 fix #1: httpx 0.28.1 has no DNSTimeout — the old
                # entry made the except clause itself raise AttributeError for
                # any exception past the first three tuple names, so fallback
                # rotation and the clean RuntimeError contract never ran.
                # Fix #2 (duplicate prevention): post-send failures mean the
                # request bytes already left the client and MAY have been
                # delivered server-side; re-POSTing on a fallback server risks
                # a twin message. Pre-send failures (Connect*/PoolTimeout)
                # carried no bytes, so rotation stays safe there; GETs are
                # side-effect free.
                if isinstance(e, (httpx.ReadTimeout, httpx.WriteTimeout,
                                  httpx.RemoteProtocolError)) and method != "GET":
                    raise RuntimeError(
                        f"post-send transport failure: {e} "
                        "(delivery may have landed; not retrying to avoid duplicate)"
                    ) from e
                if tried < len(self._servers) - 1 and len(self._servers) > 1:
                    self._active = (self._active + 1) % len(self._servers)
                    for _k, _v in zip(("token", "base_url", "callback_secret"),
                                      self._servers[self._active]):
                        setattr(self, _k, _v)
                    url = f"{self.base_url}{path}"
                    tried += 1
                    logger.info("Haven: transport failure on %s; retrying on fallback server", url)
                    continue
                raise RuntimeError(f"transport failure: {e}") from e
            # fix #5 bookkeeping: each lane attempt consumes one budget slot.
            if path.startswith("/api/webhooks"):
                self._next_webhook_at = max(self._next_webhook_at,
                                            time.monotonic() + _WEBHOOK_MIN_GAP)
            if response.status_code == 429:  # Haven: 30 webhook requests per minute
                if attempt >= tries:
                    raise RuntimeError("rate limited (30 requests/minute per IP)")
                retry_after = response.headers.get("Retry-After")
                try:
                    wait = float(retry_after) if retry_after else 2.5
                except (TypeError, ValueError):
                    wait = 2.5
                # fix #5: a Retry-After moves the SHARED deadline, so every
                # lane request (not just this retry) waits for the window.
                self._next_webhook_at = max(self._next_webhook_at,
                                            time.monotonic() + wait)
                await asyncio.sleep(min(max(wait, 2.5) * (attempt + 1), 30.0))
                continue
            if response.status_code >= 400:
                snippet = response.text[:200].replace("\n", " ")
                raise RuntimeError(f"HTTP {response.status_code}: {snippet}")
            if not response.content:
                return {}
            try:
                data = json.loads(response.text)
            except ValueError:
                return {"_raw": response.text}
            return data if isinstance(data, dict) else {"_list": data}
        raise RuntimeError("request exhausted retries")

    # ── inbound (Haven → callback listener → adapter) ──────────────────────

    def _verify_signature(self, body: bytes, header: str) -> bool:
        secrets = [s for s in self.all_callback_secrets if s]
        if not secrets or not header:
            return False
        header = header.strip()
        for cand in secrets:
            digest = hmac.new(cand.encode("utf-8"), body, hashlib.sha256).hexdigest()
            # Haven emits `sha256=<hex>` for message callbacks (src/socketHandlers/index.js
            # message path) but a bare hex digest for slash-command callbacks, so accept both.
            if any(hmac.compare_digest(c, header) for c in (f"sha256={digest}", digest)):
                return True
        return False

    def _schedule(self, payload: dict) -> bool:
        """Hand the event to the gateway loop; the HTTP thread answers Haven 2xx right away."""
        if self._loop is None or self._loop.is_closed():
            return False
        asyncio.run_coroutine_threadsafe(self._dispatch(payload), self._loop)
        return True

    async def _dispatch(self, payload: dict) -> None:
        try:
            event = str(payload.get("event") or "")
            if event == "message":
                await self._handle_message_event(payload)
            elif event == "command":
                await self._handle_command_event(payload)
            elif event == "interaction":
                await self._handle_interaction(payload)
        except Exception:
            logger.warning("Haven: inbound event processing failed", exc_info=True)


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


    async def reauthorize_native_roles(self, source):
        """Session-ingress re-auth seam (gateway/session_ingress_context.py:249): the runner
        calls this when a role_authorized flag needs an adapter-owned check instead of the
        user allowlist. Haven bot posts carry our synthetic identity (bot:<channel>) which
        can never match HAVEN_ALLOWED_USERS; the callbacks themselves are HMAC-verified
        service traffic, so the role grant is the adapter's call. Human posters still
        route through the direct allowlist/pairing verdicts before this hook runs."""
        uid = str(getattr(source, "user_id", "") or "")
        if uid.startswith("bot:"):
            return True
        # HMAC-verified human callbacks carry the Haven user FK as user_id
        # (webhookFields.js buildWebhookCallbackMessage sends authorUsername null
        # for non-webhook posts, so username never reaches this allowlist). Numeric
        # FKs prove the Haven server itself signed the wake, so the role grant holds.
        import re as _re
        return bool(_re.fullmatch(r"\d+", uid))

    async def _handle_message_event(self, payload: dict) -> None:
        message = payload.get("message") or {}
        channel_id = str(payload.get("channelId") or "")
        message_id = str(message.get("id") or "")
        if not channel_id or not message_id:
            return
        if self._dedup.is_duplicate(f"m:{channel_id}:{message_id}"):
            return
        author = message.get("author") or {}
        user_id = str(author.get("id") or "")
        username = str(author.get("username") or "") or user_id
        content = str(message.get("content") or "")
        reply_to_val = str(message.get("reply_to") or "") or None
        thread_val = str(message.get("thread_id") or "") or None
        is_bot_post = bool(message.get("is_webhook"))
        channel_code = channel_id or self.home_channel
        self._note_received(message_id, channel_code, username, content, is_bot_post)
        # Chain legs for this channel, so our own replies can echo X-Haven-Chain:
        # a human author resets the exchange to depth 1, a webhook author deepens
        # it, and the counter is capped at 4 rather than growing without bound.
        # A webhook post that is a ROOT post (no reply_to, no thread_id) starts a
        # new exchange rather than deepening one: nothing in the channel links it
        # to our previous reply, so counting it as a further leg produced false
        # refusals (a legitimate relay lost with no visible trace) after four
        # consecutive bot posts in a lane. Only threaded/replying bot hops climb.
        if is_bot_post:
            if not reply_to_val and not thread_val:
                self._chain_legs[channel_code] = 1
            elif not ({str(i) for i in self._sent_ids} & {str(reply_to_val or ""), str(thread_val or "")}):
                # A bot-to-bot loop can only close through messages this adapter
                # posted, so climbing is warranted only when this hop replies into
                # one of them. Replying into a thread anchored on a human (or on
                # another bot's own card) is a new exchange: climbing it reached the
                # cap of 4 regardless of the root-post reset and silently dropped
                # two replies in one lane at 18:55:43 (497 chars) and 19:02:28 (242
                # chars), and a third at 19:47:53 (303 chars). Restart at 2 - a bot
                # is still in the exchange - rather than at 1.
                self._chain_legs[channel_code] = 2
            else:
                self._chain_legs[channel_code] = min(int(self._chain_legs.get(channel_code, 1)) + 1, 4)
        else:
            self._chain_legs[channel_code] = 1
        if is_bot_post:
            bot_author = str(message.get("webhook_username") or "").strip() or username
            if bot_author.lower() == self.bot_name.lower():
                return  # our own post: never re-enter
            self._note_foreign_webhook(channel_code, bot_author)
            if _degenerate_content(content):
                # P15: an empty hop must not spend a chain leg or wake the agent;
                # the peer map above is still learned so the slash-command guard
                # stays armed from disk.
                logger.info("Haven: dropping degenerate bot turn (%d chars, no actionable text after tag strip) from %s in %s",
                            len(content), hash_for_log(bot_author), hash_for_log(channel_code))
                self._annotate_received(message_id, "dropped: degenerate turn")
                return
            if self.bot_named_mention and not self._names_bot(content):
                self._annotate_received(message_id, "dropped: bot post without a named @mention")
                return  # a relay inside my thread is not a request to me
            if not self._mentions_or_replies_to_bot(content, reply_to_val, thread_val):
                # Silent by design (no log line): the only trace that a bot post was
                # seen and declined is this annotation in the received buffer.
                self._annotate_received(message_id, "dropped: bot chatter, does not engage this bot")
                return  # foreign bot chatter that does not engage us
        if is_bot_post and not user_id:
            # Haven fires callbacks with author.id/username null for bot-authored
            # posts; without any identity the base drops the event silently (debug
            # level). Give the post a stable synthetic identity per channel so the
            # agent turn can run and reply.
            user_id = f"bot:{channel_code}"
            username = str(message.get("webhook_username") or "") or username or "Haven bot"
        if not is_bot_post and user_id.isdigit() and username and username != user_id:
            # Human authors arrive with the Haven DB FK as author.id ("2") and the
            # real username alongside it; identity-keyed authz (allowlist/pairing)
            # only ever sees usernames, so normalize the FK to the verified username.
            # Record the pair first: the alias hooks need FK<->username both ways,
            # because registered slash turns still carry the numeric FK.
            self._observe_user_id(user_id, username)
            user_id = username
        if not is_bot_post and await self._vault_code_intercept(user_id, content):
            # Author-bound typed one-time code for a live vault card: consumed
            # BEFORE the sender/mention gates (a bare "482913" carries no
            # mention, so the mention gate would eat it). The author check
            # lives inside the intercept (entry-bound), and True means the
            # message never reaches handle_message: the code is not journaled,
            # not logged, and nothing on this path echoes content.
            return
        if not is_bot_post and not self._sender_allowed(user_id, channel_code, username):
            logger.warning("Haven: dropping message from unauthorized sender user=%s username=%s (add to HAVEN_ALLOWED_USERS)",
                           hash_for_log(user_id), username)
            self._annotate_received(message_id, "dropped: sender not in allow-list")
            return
        if self._command_hijack_guard(content, is_bot_post, channel_code, reply_to_val, thread_val):
            logger.info("Haven: shared-channel guard dropped command turn '%s' from %s in %s "
                        "(sender did not address this bot)", self._command_head(content),
                        hash_for_log(user_id), hash_for_log(channel_code))
            self._annotate_received(message_id, "dropped: command guard, not addressed to this bot")
            return
        if self.require_mention and not self._mentions_or_replies_to_bot(content, reply_to_val, thread_val):
            logger.info("Haven: mention gate dropped '%s' from %s in %s (no @%s/reply-to-us)",
                        content[:80], hash_for_log(user_id), hash_for_log(channel_code), self.bot_name)
            self._annotate_received(message_id, "dropped: mention gate")
            return

        source = self.build_source(
            chat_id=channel_code,
            chat_name=self._channel_names.get(channel_code) or channel_code,
            chat_type="channel",
            user_id=user_id,
            user_name=username,
            message_id=message_id,
            # Bot posts carry a synthetic identity, so the runner's user allowlist
            # (HAVEN_ALLOWED_USERS) can never match them. These callbacks are HMAC-
            # verified (adapter-authenticated service traffic, no human sender to
            # allowlist), so delegate the role grant to the adapter — same seam
            # Discord uses for DISCORD_ALLOWED_ROLES.
            role_authorized=is_bot_post,
        )
        text = content or str(message.get("content") or "")
        media_urls, media_types = ([], [])
        for attachment in message.get("attachments") or []:  # not in the documented payload; be lenient
            path = self._attachment_to_cache(attachment)
            if path:
                media_urls.append(path)
                media_types.append("document")
        message_event = MessageEvent(
            text=text,
            # A webhook post is never a control-plane turn: only humans may drive
            # /approve-style commands, so a foreign bot cannot inject one at us.
            message_type=MessageType.COMMAND if (text.startswith("/") and not is_bot_post) else MessageType.TEXT,
            user_id=user_id,
            user_name=username,
            source=source,
            raw_message=message,
            message_id=message_id,
            media_urls=media_urls,
            media_types=media_types,
            reply_to_message_id=reply_to_val,
        )
        logger.info("Haven: %d chars from %s in %s", len(text), hash_for_log(user_id), hash_for_log(channel_code))
        if self.reactions_on and message_id and self.reaction_ack:
            # Queued marker on the message that woke us: when our reply lands,
            # send() swaps it for the done marker; eyes left behind mean the turn
            # died or timed out — the shared "needs a look" signal.
            if await self._set_reaction(message_id, self.reaction_ack, chat_id=channel_code):
                self._reacted[message_id] = self.reaction_ack
                while len(self._reacted) > 300:
                    self._reacted.pop(next(iter(self._reacted)))
        await self.handle_message(message_event)

    async def _handle_command_event(self, payload: dict) -> None:
        # Slash commands registered with Haven arrive signed, with the base command
        # and the remaining text (Haven does not post slash text messages to callbacks).
        command = str(payload.get("command") or "")
        args = str(payload.get("args") or "").strip()
        if not command:
            return
        author = payload.get("user") or payload.get("message", {}).get("author") or {}
        user_id = str(author.get("id") or "")
        username = str(author.get("username") or "") or user_id
        channel_id = str(payload.get("channelId") or "") or self.home_channel
        if user_id.isdigit() and username and username != user_id:
            # Registered slash turns carry the numeric FK; keep the pairing map warm so
            # resolved_allowlist_user_ids can admit username-shaped entries for them.
            self._observe_user_id(user_id, username)
        # Haven retries a failed callback once within seconds; collapse that window,
        # but keep a legit re-run of the same command minutes later.
        if self._dedup.is_duplicate(f"c:{channel_id}:{command}:{args}:{int(time.time() // 10)}"):
            return
        if not self._sender_allowed(user_id, channel_id, username):
            logger.debug("Haven: ignoring command from unauthorized user %s", hash_for_log(user_id))
            return
        text = f"/{command}" + (f" {args}" if args else "")
        # Same guard as the message path: a registered slash command in a channel
        # shared with another webhook only belongs to this agent if the sender aimed
        # it here (@this bot, or a reply to one of our posts).
        if (self.require_command_mention and self._foreign_webhooks.get(channel_id)
                and not self._mentions_or_replies_to_bot(
                    text + f" {command} {args}",
                    str(payload.get("reply_to") or "") or None,
                    str(payload.get("thread_id") or "") or None)):
            logger.info("Haven: shared-channel guard dropped command /%s from %s in %s "
                        "(sender did not address this bot)", command,
                        hash_for_log(user_id), hash_for_log(channel_id))
            return
        source = self.build_source(
            chat_id=channel_id,
            chat_name=self._channel_names.get(channel_id) or channel_id,
            chat_type="channel",
            user_id=user_id,
            user_name=username,
        )
        message_event = MessageEvent(
            text=text,
            message_type=MessageType.COMMAND,
            user_id=user_id,
            user_name=username,
            source=source,
            raw_message=payload,
        )
        logger.info("Haven: command /%s from %s", command, hash_for_log(user_id))
        await self.handle_message(message_event)


    def _attachment_to_cache(self, attachment: Any) -> Optional[str]:
        url = str((attachment or {}).get("url") or "")
        if not url:
            return None
        try:
            import urllib.request

            with urllib.request.urlopen(url, timeout=15) as response:  # Haven media proxy (http/https)
                data = response.read()
            filename = str((attachment or {}).get("filename") or "attachment")
            return cache_document_from_bytes(data, filename)
        except Exception:
            logger.debug("Haven: attachment caching failed", exc_info=True)
            return None

    # ── outbound ──────────────────────────────────────────────────────────────

    async def _set_reaction(self, message_id: str, emoji: str, *, chat_id: str = "",
                            remove: bool = False) -> bool:
        """POST/DELETE a reaction on a message via the p20 webhookEdit route.
        Never fatal: a failed marker must not eat the turn that woke.
        chat_id selects the webhook token that can see that channel; without it a
        reaction outside the home channel 404s 'Message not found'."""
        if not self.reactions_on or not message_id or not emoji:
            return False
        method = "DELETE" if remove else "POST"
        token = self._token_for(chat_id) if chat_id else self.token
        try:
            await self._request(method, f"/api/webhooks/{token}/messages/{message_id}/reactions",
                                body={"emoji": emoji}, tries=1)
            return True
        except Exception as e:
            logger.warning("Haven reaction %s on %s failed: %s", emoji, message_id, e)
            return False

    async def send(self, chat_id: str, content: str, reply_to: Optional[str] = None,
                   metadata: Optional[dict[str, Any]] = None) -> SendResult:
        if _degenerate_content(content):
            # P15: whitespace/tag-scaffolding turns spend a chain leg and (when
            # non-silent) wake the peer with nothing to act on. Refuse pre-POST.
            return SendResult(success=False, error="degenerate content: empty/whitespace or only tag scaffolding")
        last_id = None
        token = self._token_for(chat_id)
        chain = self._chain_header(chat_id)
        if int(chain.get("X-Haven-Chain") or 1) > 3:
            # server.js:1728 refuses depth > 3 with retry:false, so asking would
            # only burn a request and hand the channel a silent failure.
            return SendResult(success=False, error="chain depth cap: X-Haven-Chain would be "
                               f"{chain.get('X-Haven-Chain')}; refusing another bot-to-bot leg in {chat_id}")
        thread_id = str((metadata or {}).get("thread_id") or "") or None
        chunks = self._split_message(content, chat_id)
        is_board = str(chat_id) == self.board_channel
        card_id = str(self._status_cards.get(str(chat_id)) or "") if is_board else ""
        if card_id and len(chunks) > 1:
            # A status card holds one message (PATCH has the same 4000-char cap as a
            # post), so a long status text posts fresh and drops the card pointer.
            self._status_cards.pop(str(chat_id), None)
            self._save_persisted_state()
            card_id = ""
        for index, chunk in enumerate(chunks):
            body: dict[str, Any] = {"content": chunk}
            if reply_to and self._reply_to_mode != "off" and (
                    self._reply_to_mode == "all" or index == 0):
                body["reply_to"] = str(reply_to)
            if thread_id:
                # A post lands inside a thread only through thread_id (reply_to alone
                # keeps a main-channel reply); the parent must be top-level in this
                # bot's channel, which the server enforces with a 400.
                body["thread_id"] = str(thread_id)
            if is_board and self.status_silent:
                # server.js:1734 takeSilent: the lane still sees the card, nobody gets
                # notified. A bare "@silent" prefix on the content does the same server
                # side, so the agent can opt in per message without this knob.
                body["silent"] = True
            if is_board and index == 0 and self.status_label:
                body["username"] = self.status_label  # server.js:1747 per-message name
            if is_board and index == 0 and self.status_avatar:
                body["avatar_url"] = self.status_avatar  # server.js:1751 per-message avatar
            try:
                if card_id and index == 0:
                    # One live card per lane: rewrite it through the edit route
                    # (webhookEdit.js:24) instead of stacking a post per phase.
                    result = await self._request("PATCH", f"/api/webhooks/{token}/messages/{card_id}",
                                                 body=body, tries=2)
                else:
                    result = await self._request("POST", f"/api/webhooks/{token}", body=body,
                                                 tries=2, headers=chain)
            except Exception as e:
                why = str(e)
                if card_id and index == 0:
                    # Card gone, protected, or the fork has no edit route: post fresh
                    # rather than lose the status line entirely.
                    logger.info("Haven: status card PATCH in %s refused (%s); posting fresh",
                                chat_id, why[:120])
                    self._status_cards.pop(str(chat_id), None)
                    self._save_persisted_state()
                    card_id = ""
                    try:
                        result = await self._request("POST", f"/api/webhooks/{token}", body=body,
                                                     tries=2, headers=chain)
                    except Exception as e2:
                        return SendResult(success=False, error=str(e2))
                elif thread_id and "HTTP 400" in why and "thread_id" in why:
                    body.pop("thread_id", None)
                    try:
                        result = await self._request("POST", f"/api/webhooks/{token}", body=body,
                                                     tries=2, headers=chain)
                        logger.info("Haven: thread_id %s refused in %s; posted top-level",
                                    thread_id, chat_id)
                    except Exception as e2:
                        return SendResult(success=False, error=str(e2))
                else:
                    return SendResult(success=False, error=why)
            last_id = str(result.get("message_id") or (card_id if index == 0 else "")
                          or last_id or "") or None
            if last_id:
                self._sent_ids.append(last_id)
                if is_board and self.status_single_card and len(chunks) == 1:
                    self._status_cards[str(chat_id)] = str(last_id)
                self._save_persisted_state()
            # 2026-12-19 fix #5: fixed gap removed — _request paces every
            # webhook-lane request through the shared _next_webhook_at deadline.
        if reply_to and reply_to in self._reacted:
            # A reply landed for a message we had marked: swap eyes for the
            # done marker on the SOURCE message, not the reply — the source is
            # where the channel scan looks.
            ack = self._reacted.pop(reply_to)
            if ack != self.reaction_done:
                await self._set_reaction(reply_to, ack, chat_id=chat_id, remove=True)
            await self._set_reaction(reply_to, self.reaction_done, chat_id=chat_id)
        return SendResult(success=True, message_id=last_id)

    async def send_typing(self, chat_id: str, metadata: Optional[dict[str, Any]] = None) -> None:
        return None  # Haven's webhook API has no typing indicator


    # ── exec-approval + slash-confirm cards (Discord-gateway style) ──────


    async def _send_attachment(self, chat_id: str, path: str, caption: str = "", *,
                               file_name: Optional[str] = None,
                               reply_to: Optional[str] = None,
                               metadata: Optional[dict[str, Any]] = None) -> SendResult:
        # kwargs widened for stream_consumer_ceiling's handoff call site
        # (send_reply_as_file passes caption=None, file_name, reply_to, metadata) —
        # same grammar Telegram's send_reply_document accepts.
        caption = caption or ""
        # Caption wire-fit vs Haven's own content cap: the core chokepoint
        # _media_caption_split (gateway/outbound/senders.py:24) allows captions up to
        # _DEFAULT_CAPTION_LIMIT=4096 codepoints, but the webhook route rejects over-long
        # content even with files (server.js:1754: content.length > 4000 -> 400
        # 'Content max 4000 chars'; JS .length counts UTF-16 units, so a surrogate pair
        # counts 2). The 4001-4096 band would 400 and drop the file. Mirror core's own
        # fallback for "text does not fit a caption": deliver the caption as text first
        # (send() chunks at 2400 and honors reply_to), upload the file caption-less.
        if caption and sum(2 if ord(ch) > 0xFFFF else 1 for ch in caption) > 4000:
            text_res = await self.send(chat_id=chat_id, content=caption,
                                       reply_to=reply_to, metadata=metadata)
            if not text_res.success:
                return text_res
            caption = ""
        from pathlib import Path

        file_path = Path(path)
        if not file_path.exists():
            return SendResult(success=False, error=f"attachment not found: {file_path.name}")
        payload: dict[str, Any] = {}
        if caption:
            payload["content"] = caption
        if reply_to:
            payload["reply_to"] = str(reply_to)
        if str(chat_id) == self.board_channel and self.status_silent:
            payload["silent"] = True  # server.js:1734 takeSilent
        if str(chat_id) == self.board_channel and self.status_label:
            payload["username"] = self.status_label  # server.js:1747 per-message name
        multipart = {
            "payload_json": (None, json.dumps(payload), "application/json"),
            "files[0]": (file_name or file_path.name, file_path.read_bytes(), "application/octet-stream"),
        }
        try:
            result = await self._request("POST", f"/api/webhooks/{self.token}", body=None, multipart=multipart)
        except Exception as e:
            return SendResult(success=False, error=f"Haven attachment send failed: {e}")
        return SendResult(success=True, message_id=str(result.get("message_id") or "") or None)

    async def send_image_file(self, chat_id: str, image_path: str, caption: str = "", *,
                              file_name: Optional[str] = None,
                              reply_to: Optional[str] = None,
                              metadata: Optional[dict[str, Any]] = None,
                              **kwargs) -> SendResult:
        # Param name follows BasePlatformAdapter.send_image_file(image_path=...): cron
        # (scheduler_delivery_media) and gateway routes call with the base kw grammar, so
        # a 'path' name TypeErrors on every cron image send; **kwargs swallows extras.
        return await self._send_attachment(chat_id, image_path, caption,
                                           file_name=file_name, reply_to=reply_to,
                                           metadata=metadata)

    async def send_document(self, chat_id: str, file_path: str, caption: str = "", *,
                            file_name: Optional[str] = None,
                            reply_to: Optional[str] = None,
                            metadata: Optional[dict[str, Any]] = None,
                            **kwargs) -> SendResult:
        return await self._send_attachment(chat_id, file_path, caption,
                                           file_name=file_name, reply_to=reply_to,
                                           metadata=metadata)

    async def send_video(self, chat_id: str, video_path: str, caption: str = "", *,
                         file_name: Optional[str] = None,
                         reply_to: Optional[str] = None,
                         metadata: Optional[dict[str, Any]] = None,
                         **kwargs) -> SendResult:
        # Haven's webhook file route serves any file type, so override the base
        # fallback-notice stubs for native video/voice delivery (parity with
        # platforms that implement send_video/send_voice).
        return await self._send_attachment(chat_id, video_path, caption,
                                           file_name=file_name, reply_to=reply_to,
                                           metadata=metadata)

    async def send_voice(self, chat_id: str, audio_path: str, caption: str = "", *,
                         file_name: Optional[str] = None,
                         reply_to: Optional[str] = None,
                         metadata: Optional[dict[str, Any]] = None,
                         **kwargs) -> SendResult:
        return await self._send_attachment(chat_id, audio_path, caption,
                                           file_name=file_name, reply_to=reply_to,
                                           metadata=metadata)

    def reply_message_count(self, content: str, metadata: Optional[dict[str, Any]] = None) -> int:
        """Messages send() would post for content — the stream ceiling's gate
        (#152012; Discord/Telegram parity). The ceiling calls this on the
        type(adapter), so a plain method on the class qualifies us."""
        return max(1, len(self._split_message(content, "")))

    async def edit_message(self, chat_id: str, message_id: str, content: str,
                           metadata: Optional[dict[str, Any]] = None,
                           *, finalize: bool = False) -> SendResult:
        # Core contract (gateway/stream_consumer_transport.py:33): "adapters must accept
        # finalize= even when False (test-guarded)"; every sibling plugin adapter declares
        # ``*, finalize: bool = False`` (buzz/google_chat/matrix/mattermost/whatsapp). Haven
        # accepts it and layout does not change on finalize (Telegram re-renders MarkdownV2
        # only then); overflow splitting below applies to every edit, finalize or not.
        # Discord parity _edit_overflow_split (discord adapter.py:3267): an oversized
        # final edit patches chunk 1 into the target and sends chunks 2..N as replies
        # anchored to the previous chunk, so a long stream-final stays readable instead
        # of 400ing against Haven's 4000-char content cap. Discord gates the same
        # behaviour on the API error string because it has no cheap pre-flight.
        chunks = self._split_message(content, chat_id)
        if len(chunks) > 1:
            return await self._edit_overflow_split(chat_id, message_id, chunks)
        try:
            await self._request("PATCH", f"/api/webhooks/{self.token}/messages/{message_id}",
                                body={"content": content})
        except Exception as e:
            return SendResult(success=False, error=str(e))
        return SendResult(success=True, message_id=str(message_id))

    async def _edit_overflow_split(self, chat_id: str, message_id: str, chunks: list[str]) -> SendResult:
        """Discord parity (discord adapter.py:3267 _edit_overflow_split): PATCH chunk 1
        into message_id, POST chunks 2..N each replying to the previous. A continuation
        failure still returns success plus raw_response['partial_overflow'] so the
        stream consumer delivers the tail (base.py:1577 contract); only the first-chunk
        edit failing is a real failure. ``message_id`` returns the LAST delivered chunk
        (base.py:1582 contract: edits target the newest chunk)."""
        try:
            await self._request("PATCH", f"/api/webhooks/{self.token}/messages/{message_id}",
                                body={"content": chunks[0]})
        except Exception as e:
            return SendResult(success=False, error=str(e))
        continuation_ids: list[str] = []
        prev_id = str(message_id)
        delivered = 1
        for chunk in chunks[1:]:
            try:
                result = await self._request("POST", f"/api/webhooks/{self.token}",
                                             body={"content": chunk, "reply_to": prev_id}, tries=2)
            except Exception as send_err:
                # Drop the reply anchor and retry once — Discord adapter.py:3303 fallback
                # for deleted/invalid anchors.
                logger.warning("Haven: overflow continuation failed (%s); retrying unanchored", str(send_err)[:120])
                try:
                    result = await self._request("POST", f"/api/webhooks/{self.token}",
                                                 body={"content": chunk}, tries=2)
                except Exception as retry_err:
                    last_id = continuation_ids[-1] if continuation_ids else prev_id
                    return SendResult(success=True, message_id=last_id,
                                      continuation_message_ids=tuple(continuation_ids),
                                      raw_response={"partial_overflow": True, "delivered_chunks": delivered,
                                                   "total_chunks": len(chunks), "last_message_id": last_id,
                                                   "continuation_message_ids": tuple(continuation_ids)})
            new_id = str(result.get("message_id") or "")
            if new_id:
                continuation_ids.append(new_id)
                self._sent_ids.append(new_id)
                self._save_persisted_state()
                prev_id = new_id
            delivered += 1
            # 2026-12-19 fix #5: fixed gap removed — _request paces every
            # webhook-lane request through the shared _next_webhook_at deadline.
        last_id = continuation_ids[-1] if continuation_ids else str(message_id)
        return SendResult(success=True, message_id=last_id,
                          continuation_message_ids=tuple(continuation_ids),
                          raw_response={"message_ids": tuple([str(message_id), *continuation_ids]),
                                        "last_message_id": last_id,
                                        "continuation_message_ids": tuple(continuation_ids)})

    async def delete_message(self, chat_id: str, message_id: str) -> bool:
        """Base contract: True on success; a platform without a deletion API returns False
        and callers leave it. Haven REST has the route (verified on the live server:
        DELETE /api/webhooks/:token/messages/:messageId) so the stream consumer can clear
        a stale preview next to a fresh final, and ephemeral system replies can expire.
        chat_id is unused: the route scopes to the webhook's own channel; the server
        deletes the bot's own webhook posts without moderation and 403s foreign posts."""
        mid = str(message_id or "").strip()
        if not mid.isdigit():  # Haven message ids are integers (sentinels read as no-op)
            return False
        try:
            result = await self._request("DELETE", f"/api/webhooks/{self.token}/messages/{mid}")
        except Exception as e:
            logger.debug("Haven: delete_message failed (%s): %s", mid, str(e)[:120])
            return False
        return bool(result.get("success", True))

    async def create_handoff_thread(self, parent_chat_id: str,
                                    name: str) -> Optional[str]:
        """Core gate contract: base.py returns None (callers at run_startup.py:1818 /
        slash_commands_session.py:1532 then say "branch in place"); Discord seeds a real
        thread and hands back its id.

        Haven threads are plain top-level posts whose replies carry thread_id = root
        message id, so the handoff thread IS the seed post: post the seed line top-level
        and return its message_id — core's later sends then carry thread_id and land
        inside it (webhook route consumes thread_id; _standalone_send mirrors it).
        """
        seed = f"Hermes handoff thread: {str(name or 'session')}"[:4000]
        try:
            result = await self._request("POST", f"/api/webhooks/{self._token_for(parent_chat_id)}",
                                         body={"content": seed})
        except Exception as e:
            logger.info("Haven: handoff thread seed refused (%s); core will branch in place",
                        str(e)[:120])
            return None
        message_id = str(result.get("message_id") or "") or None
        if not message_id:
            return None
        self._sent_ids.append(message_id)
        self._save_persisted_state()  # thread replies must read as addressed to us
        return message_id

    def _split_message(self, content: str, chat_id: str) -> list[str]:
        limit = min(self.max_message_length, self.max_message_length_for_chat(chat_id))
        # Unit-aware packing: Haven's webhook route caps 'content' at 4000 UTF-16 code units
        # (server.js:1754 measures with JS string.length, surrogate pairs = 2). Codepoint
        # math (len) undercounts astral text (emoji), letting astral-heavy replies build
        # over-cap chunks the server 400s and the reply then silently drops.
        # 2026-12-19 fix #6 (low): preserve blank lines. The old comprehension
        # dropped every empty line and rejoined with "\n", collapsing paragraph
        # breaks. Pack ALL lines; strip blank runs only at chunk EDGES.
        paragraphs = content.split("\n")
        chunks: list[str] = []
        current = ""
        for paragraph in paragraphs:
            if _utf16_len(paragraph) > limit:
                if current:
                    chunks.append(current)
                    current = ""
                rest = paragraph
                while rest:
                    piece, rest = _utf16_take(rest, limit)
                    chunks.append(piece)
                continue
            candidate = f"{current}\n{paragraph}" if current else paragraph
            if _utf16_len(candidate) > limit:
                chunks.append(current)
                current = paragraph
            else:
                current = candidate
        if current:
            chunks.append(current)
        chunks = [c.strip("\n") for c in chunks]
        chunks = [c for c in chunks if c]
        return chunks or [_utf16_take(content, limit)[0]]


    async def get_chat_info(self, chat_id: str) -> dict[str, Any]:
        return {"name": self._channel_names.get(chat_id) or chat_id, "type": "channel", "chat_id": chat_id}


async def _standalone_send(pconfig, chat_id: str, message: str, *, thread_id: Optional[str] = None,
                           media_files: Optional[list] = None, force_document: bool = False,
                           caption: Optional[str] = None) -> dict[str, Any]:
    """Out-of-process delivery for cron jobs running apart from the gateway (send_message tool).

    Mirrors Discord's standalone sender grammar: media_files entries are bare paths or
    (path, is_voice) tuples; caption rides on the first uploaded file (caption_pending),
    missing files fall back to posting the caption as plain text. Haven's webhook file
    route consumes the same payload_json/files[0] multipart as the live adapter
    (webhookFiles.js:99-103), so attachments are actually delivered here instead of
    silently dropped. force_document is a no-op: every media file is uploaded raw.
    """
    extra = getattr(pconfig, "extra", {}) or {}
    token = str(_env_or_extra(extra, "HAVEN_TOKEN", "token") or "").strip()
    base = str(_env_or_extra(extra, "HAVEN_BASE_URL", "base_url") or "").rstrip("/")
    if not token or not base:
        return send_error("HAVEN_TOKEN and HAVEN_BASE_URL must be configured")
    # Same one-channel-per-token rule as the live adapter: a post aimed at the
    # board channel goes out on the board row's token.
    _board_channel = (_target_env("HAVEN_BOARD_CHANNEL")
                      or str(extra.get("board_channel") or "")).strip()
    _board_token = (_target_env("HAVEN_BOARD_TOKEN")
                    or str(extra.get("board_token") or "")).strip()
    if _board_channel and _board_token and str(chat_id) == _board_channel:
        token = _board_token
    media: list[str] = []
    for entry in media_files or []:
        if isinstance(entry, (tuple, list)):
            media.append(str(entry[0]))
        else:
            media.append(str(entry))
    # Caption wire-fit, same rule as live _send_attachment: Haven rejects content over
    # 4000 UTF-16 units even on file uploads (server.js:1754), while core's
    # _media_caption_split allows captions up to 4096 codepoints. An over-limit caption
    # rides text chunks instead of the media bubble, so nothing 400s and nothing is lost.
    if caption and sum(2 if ord(ch) > 0xFFFF else 1 for ch in caption) > 4000:
        message = (f"{message}\n\n{caption}" if message else caption).strip()
        caption = None
    # Unit-aware packing (same rule as _split_message): DEFAULT_REPLY_CHUNK counts UTF-16
    # code units, so astral-heavy standalone replies cannot build over-wire-cap chunks.
    chunks: list[str] = []
    rest = message
    while rest:
        piece, rest = _utf16_take(rest, DEFAULT_REPLY_CHUNK)
        chunks.append(piece)
    caption_pending = bool(caption)
    warnings: list[str] = []
    url = f"{base}/api/webhooks/{token}"

    async def _post(client, *, body=None, multipart=None):
        """POST json or multipart with Retry-After pacing on 429s -> (ok, message_id, error)."""
        for attempt in range(4):
            if multipart is not None:
                response = await client.post(url, files=multipart)
            else:
                response = await client.post(url, json=body)
            if response.status_code == 429:
                retry_after = response.headers.get("Retry-After")
                try:
                    wait = float(retry_after) if retry_after else 2.5
                except (TypeError, ValueError):
                    wait = 2.5
                await asyncio.sleep(min(max(wait, 2.5) * (attempt + 1), 30.0))
                continue
            if response.status_code >= 400:
                return False, "", f"HTTP {response.status_code}"
            data = json.loads(response.text or "{}")
            return True, str(data.get("message_id") or ""), ""
        return False, "", "rate-limited after 4 attempts"

    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            last_id = ""
            for idx, part in enumerate(chunks):
                body = {"content": part}
                if thread_id:
                    body["thread_id"] = str(thread_id)
                ok, mid, err = await _post(client, body=body)
                if not ok:
                    return send_error(f"Haven standalone send failed: {err} (chunk {idx + 1}/{len(chunks)})")
                if mid:
                    last_id = mid
                if idx + 1 < len(chunks) or media:
                    await asyncio.sleep(2.1)  # 30 requests/minute limiter
            from pathlib import Path

            for media_path in media:
                p = Path(media_path)
                if not p.exists():
                    if caption_pending:
                        fb = {"content": caption or ""}
                        if thread_id:
                            fb["thread_id"] = str(thread_id)
                        ok, _mid, err = await _post(client, body=fb)
                        if not ok:
                            logger.warning("Haven caption-fallback send failed for missing media: %s", err)
                        caption_pending = False
                    warnings.append(f"media file not found: {p.name}")
                    continue
                payload: dict[str, Any] = {}
                if caption_pending:
                    payload["content"] = caption or ""
                    caption_pending = False
                if thread_id:
                    payload["thread_id"] = str(thread_id)
                multipart = {
                    "payload_json": (None, json.dumps(payload), "application/json"),
                    "files[0]": (p.name, p.read_bytes(), "application/octet-stream"),
                }
                ok, mid, err = await _post(client, multipart=multipart)
                if not ok:
                    return send_error(f"Haven standalone media send failed: {err} ({p.name})")
                if mid:
                    last_id = mid
                await asyncio.sleep(2.1)
            if caption_pending and caption:
                # No upload carried the caption: post it so it is never lost.
                fb = {"content": caption}
                if thread_id:
                    fb["thread_id"] = str(thread_id)
                ok, mid, err = await _post(client, body=fb)
                if ok and mid:
                    last_id = mid
        result = {"success": True, "message_id": last_id, "chunks": len(chunks)}
        if warnings:
            result["warnings"] = warnings
        return result
    except Exception as e:
        logger.debug("Haven standalone send raised", exc_info=True)
        return send_error(f"Haven standalone send failed: {e}")


# Cron/send_message media policy: with policy=None the core routes media-bearing sends
# through generic routing that drops attachments for plugins whose standalone sender
# ignores media_files. Declaring the policy makes media go to _standalone_send with
# caption/media_files kwargs; reply_file_over mirrors MAX_SPLIT_MESSAGES (ceiling chip).
try:
    from gateway.platforms.send_targets import StandaloneSendPolicy

    _STANDALONE_POLICY = StandaloneSendPolicy(
        label="Haven", media=True, captionable=True, empty_list_between_chunks=True,
        reply_file_over=8,
    )
except Exception:
    _STANDALONE_POLICY = None


def register(ctx):
    """Plugin entry point: called by the Hermes plugin system."""
    ctx.register_platform(
        name="haven",
        label="Haven",
        dashboard_description="Relay messages between a Haven channel and Hermes via Haven's webhook bot API.",
        docs_url="https://github.com/ancsemi/Haven/blob/main/GUIDE.md#bot--webhook-developer-guide",
        adapter_factory=HavenAdapter,
        check_fn=check_haven_requirements,
        is_connected=_is_connected,
        required_env=["HAVEN_TOKEN", "HAVEN_BASE_URL", "HAVEN_CALLBACK_SECRET"],
        install_hint="pip install httpx (already in the Hermes venv)",
        env_enablement_fn=_env_enablement,
        cron_deliver_env_var="HAVEN_HOME_CHANNEL",
        standalone_sender_fn=_standalone_send,
        standalone_send=_STANDALONE_POLICY,
        allowed_users_env="HAVEN_ALLOWED_USERS",
        allow_all_env="HAVEN_ALLOW_ALL_USERS",
        max_message_length=DEFAULT_REPLY_CHUNK,
        emoji="⬡",
        # 'haven:3fe0474b', 'haven:3fe0474b:603' (post inside that thread) and the two
        # configured channels by display name are this platform's own target syntax.
        parse_target_ref_fn=_parse_haven_target_ref,
        # Haven's webhook bot API can only POST new messages: it has no edit and no
        # delete, so a status bubble posted on a long turn stays in the channel forever
        # (core otherwise defaults interim/heartbeat lanes on for a plugin platform that
        # declares no display_tier). The tool chips stay on; the three permanent-bubble
        # lanes are declared off here so a stock install is quiet without per-user YAML.
        display_overrides={
            "interim_assistant_messages": False,
            "long_running_notifications": False,
            "busy_ack_detail": False,
        },
        pii_safe=False,
        allow_update_command=True,
        platform_hint=(
            "You are chatting via Haven, a self-hosted Discord alternative. Messages render "
            "Discord-flavoured markdown (bold, italics, links, code blocks, spoilers, mentions) and are "
            "capped at 4000 characters; long replies are split automatically. The bot posts into one "
            "assigned channel and hears it through signed callbacks; DMs never reach it. Rate limit: 30 "
            "webhook requests per minute, so never spam sends. Slash commands the user sees start with "
            "the registered command word; other '/' text arrives verbatim."
        ),
    )
