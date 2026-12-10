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
from urllib.parse import urlsplit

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

MAX_MESSAGE_LENGTH = 4000  # Haven webhook content cap
DEFAULT_REPLY_CHUNK = 2400  # our chunk size: comfortably under the server cap
DEFAULT_BIND = "127.0.0.1:8646"
DEFAULT_PATH = "/haven-callback"
_TRUTHY = {"1", "true", "yes", "on"}

# Command-shaped text: Hermes' own control plane (/approve, /deny, /new, /skill ...)
# arrives as ordinary message text, because Haven only fires ``event: command``
# callbacks for commands *it* registered. A bare approval verb is the same hazard.
_SLASH_HEAD_RE = re.compile(r"^/([A-Za-z][\w-]*)(?:\s|$)")
_APPROVAL_HEADS = {"approve", "deny", "allow", "reject", "cancel"}

# Turn-sanity predicate (P15 port): a message can be well-formed and still carry
# NO actionable text. Measured live on the shared channel: msg 259 (reply->254)
# had a whole body of `<system-reminder>` + `</system-reminder>` -- it passed the
# reply gate, spent a bot->bot chain leg and woke the receiving agent with zero
# information. The same shape is producible from this side, so the predicate
# guards inbound AND outbound.
_TAG_SCAFFOLD_RE = re.compile(r"<\s*/?[A-Za-z][\w.:-]*\s*/?>")


def _degenerate_content(content: Any) -> bool:
    """True when a turn is empty, whitespace, or ONLY complete tag-shaped scaffolding.

    Deliberately narrow: only whole ``<tag>`` / ``</tag>`` tokens are stripped, so
    prose containing a bare ``<`` or an unbalanced bracket survives the strip.
    """
    text = str(content or "")
    if not text.strip():
        return True
    return not _TAG_SCAFFOLD_RE.sub("", text).strip()


_ENV_SPEC = (
    ("HAVEN_TOKEN", "token", None),
    ("HAVEN_BASE_URL", "base_url", None),
    ("HAVEN_CALLBACK_SECRET", "callback_secret", None),
    ("HAVEN_CALLBACK_BIND", "callback_bind", None),
    ("HAVEN_CALLBACK_PATH", "callback_path", None),
    ("HAVEN_BOT_NAME", "bot_name", None),
    ("HAVEN_REGISTER_COMMAND", "register_command", None),
)


def _env_or_extra(extra: dict, env: str, key: str, default: Any = "") -> Any:
    """Env var overrides config.yaml ``extra``."""
    return _get_scoped_secret(env) or extra.get(key, default)


def _truthy_extra(extra: dict, env: str, key: str, default: bool) -> bool:
    raw = _get_scoped_secret(env)
    if raw:
        return str(raw).lower() in _TRUTHY
    return bool(extra.get(key, default))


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


class HavenCallbackServer:
    """Stdlib ThreadingHTTPServer serving the Haven webhook callback endpoint.

    Runs in its own thread; verifies the HMAC signature, then schedules the
    adapter's async event handling back on the gateway's event loop.
    """

    def __init__(self, adapter: "HavenAdapter", bind: str, path: str):
        self.adapter = adapter
        self.path = path if path.startswith("/") else f"/{path}"
        host, _, port = bind.partition(":")
        self.httpd = ThreadingHTTPServer((host or "127.0.0.1", int(port or 8646)), self._make_handler())

    def _make_handler(self):
        adapter, path = self.adapter, self.path

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, *args, **kwargs):  # quiet; the adapter logs events itself
                return

            def do_POST(self):
                if urlsplit(self.path).path != path:
                    return self._reply(404, {"error": "unknown path"})
                length = int(self.headers.get("Content-Length") or 0)
                if length <= 0 or length > 1_000_000:
                    return self._reply(400, {"error": "bad body"})
                body = self.rfile.read(length)
                if not adapter._verify_signature(body, self.headers.get("X-Haven-Signature", "")):
                    logger.warning("Haven: rejected callback with an invalid signature")
                    return self._reply(401, {"error": "bad signature"})
                try:
                    payload = json.loads(body.decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    return self._reply(400, {"error": "bad JSON"})
                if not adapter._schedule(payload):
                    return self._reply(503, {"error": "adapter not running"})
                return self._reply(200, {"success": True})

            def _reply(self, code: int, obj: dict):
                data = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        return _Handler

    def start(self) -> None:
        self.thread = threading.Thread(target=self.httpd.serve_forever, name="haven-callback", daemon=True)
        self.thread.start()

    def stop(self) -> None:
        with contextlib.suppress(Exception):
            self.httpd.shutdown()
            self.httpd.server_close()


class HavenAdapter(BasePlatformAdapter):
    """Async Haven adapter: local callback listener for inbound, webhook REST for outbound."""

    # Platforms with a hard message cap set _EA_CARD_CAP so the exec-approval card
    # (header + reason + deadline + fenced command) always fits; Haven's webhook cap
    # is 4000 and components ride alongside the text.
    _EA_CARD_CAP = 3600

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
        # P3: shared-channel command guard. Defaults ON — a channel hosting a second
        # webhook must not let either agent answer a slash command aimed at the other.
        self.require_command_mention = _truthy_extra(
            extra, "HAVEN_REQUIRE_COMMAND_MENTION", "require_command_mention", True)
        # Self-hosted Haven servers ship a self-signed cert (see Haven's own GUIDE.md), so the
        # TLS probe fails by default on LAN installs. Opt in explicitly; never default-on.
        self.insecure_tls = _truthy_extra(extra, "HAVEN_INSECURE_TLS", "insecure_tls", False)
        self.max_message_length = int(extra.get("max_message_length") or DEFAULT_REPLY_CHUNK)
        self._client: Optional[Any] = None
        self._server: Optional[HavenCallbackServer] = None
        self._dedup = MessageDeduplicator()
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._sent_ids: deque = deque(maxlen=500)  # message ids we posted (reply-to mention gate)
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
        self._expiry_tasks: set = set()               # keep asyncio task refs alive
        try:
            self._card_expiry_s = max(60.0, float(os.environ.get("HAVEN_CARD_EXPIRY_S", "1830")))
        except ValueError:
            self._card_expiry_s = 1830.0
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
            return self._fail("connect_failed", f"All Haven servers unreachable: {last_error}", retryable=True)
        self._loop = asyncio.get_running_loop()
        try:
            self._server = HavenCallbackServer(self, self.callback_bind, self.callback_path)
            self._server.start()
        except OSError as e:
            return self._fail("listener_failed", f"Haven callback listener could not bind {self.callback_bind}: {e}", retryable=False)
        if self.register_command:
            await self._register_command()
        self._mark_connected()
        logger.info("Haven: connected to %s; callback listener on %s%s", self.base_url, self.callback_bind, self.callback_path)
        return True

    async def disconnect(self) -> None:
        self._mark_disconnected()
        with contextlib.suppress(Exception):
            self._release_platform_lock()
        if self._server is not None:
            self._server.stop()
            self._server = None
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

    # ── REST ──────────────────────────────────────────────────────────────────

    async def _request(self, method: str, path: str, body: Optional[dict] = None, *,
                       tries: int = 1, multipart: Optional[dict] = None) -> dict:
        if self._client is None:
            raise RuntimeError("Haven HTTP client is not initialised")
        url = f"{self.base_url}{path}"
        tried = 0
        for attempt in range(tries + 1):
            kwargs: dict[str, Any] = {}
            if multipart is not None:
                kwargs["files"] = multipart
            elif body is not None:
                kwargs["json"] = body
            try:
                response = await self._client.request(method, url, **kwargs)
            except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout,
                    httpx.DNSTimeout, httpx.RemoteProtocolError) as e:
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
            if response.status_code == 429:  # Haven: 30 webhook requests per minute
                if attempt >= tries:
                    raise RuntimeError("rate limited (30 requests/minute per IP)")
                retry_after = response.headers.get("Retry-After")
                try:
                    wait = float(retry_after) if retry_after else 2.5
                except (TypeError, ValueError):
                    wait = 2.5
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
            }
            self._state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._state_path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(data), encoding="utf-8")
            os.replace(tmp, self._state_path)
        except OSError as exc:
            logger.warning("Haven: state save failed: %s", exc)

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
                return
            if not self._mentions_or_replies_to_bot(content, reply_to_val, thread_val):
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
            user_id = username
        if not is_bot_post and not self._sender_allowed(user_id, channel_code, username):
            logger.warning("Haven: dropping message from unauthorized sender user=%s username=%s (add to HAVEN_ALLOWED_USERS)",
                           hash_for_log(user_id), username)
            return
        if self._command_hijack_guard(content, is_bot_post, channel_code, reply_to_val, thread_val):
            logger.info("Haven: shared-channel guard dropped command turn '%s' from %s in %s "
                        "(sender did not address this bot)", self._command_head(content),
                        hash_for_log(user_id), hash_for_log(channel_code))
            return
        if self.require_mention and not self._mentions_or_replies_to_bot(content, reply_to_val, thread_val):
            logger.info("Haven: mention gate dropped '%s' from %s in %s (no @%s/reply-to-us)",
                        content[:80], hash_for_log(user_id), hash_for_log(channel_code), self.bot_name)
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

    async def _handle_interaction(self, payload: dict) -> None:
        """Button/dropdown clicks on our own messages. Custom-id grammar (shared
        with the Discord/WhatsApp gateway adapters): ``cl:<clarify_id>`` clarify
        picks, ``appr:<approval_id>:<choice>`` exec-approval taps, and
        ``sc:<choice>:<confirm_id>`` slash-confirm taps."""
        interaction = payload.get("interaction") or {}
        custom_id = str(interaction.get("custom_id") or "")
        if interaction.get("id") and self._dedup.is_duplicate(f"i:{interaction['id']}"):
            return
        if custom_id.startswith("appr:"):
            await self._resolve_approval_click(interaction)
            return
        if custom_id.startswith("sc:"):
            await self._resolve_confirm_click(interaction)
            return
        if not custom_id.startswith("cl:"):
            logger.debug("Haven: ignoring interaction %s", hash_for_log(custom_id))
            return
        clarify_id = custom_id.split(":", 1)[1]
        values = interaction.get("values")
        fields = interaction.get("fields")
        try:
            from tools.clarify_gateway import get_pending, mark_awaiting_text, resolve_gateway_clarify
            pending = get_pending(clarify_id)
            labels = [str(c) for c in (getattr(pending, "choices", None) or [])] if pending else []
            if values:  # dropdown pick
                picks = [str(v) for v in values]
                if picks == ["__other__"]:
                    mark_awaiting_text(clarify_id)
                    return
                resolved = [labels[int(p)] if p.isdigit() and 0 <= int(p) < len(labels) else p for p in picks]
                resolve_gateway_clarify(clarify_id, ", ".join(resolved))
            elif fields:  # modal_submit fallback form (no text boxes in normal messages)
                answers = [str(f.get("value") or "") for f in fields if isinstance(f, dict)]
                resolve_gateway_clarify(clarify_id, "\n".join(a for a in answers if a))
        except Exception:
            logger.debug("Haven: clarify interaction resolution failed", exc_info=True)

    def _bounded_note(self, table: dict, key: str, value: str) -> None:
        """Remember one interactive-prompt binding, FIFO-bounded: a bounced or long-running
        gateway forgets the oldest cards, and a tap on a forgotten card resolves to count
        0 (fail closed: the waiter already timed out and the command did not run)."""
        table[str(key)] = str(value)
        while len(table) > self._interactive_cache_size:
            table.pop(next(iter(table)))

    def _bounded_card(self, table: dict, key: str, value) -> None:
        """Same FIFO bound as _bounded_note; the value is a (message_id, buttons) pair."""
        table[str(key)] = value
        while len(table) > self._interactive_cache_size:
            table.pop(next(iter(table)))

    async def _disable_card_buttons(self, message_id: str, buttons: Optional[list]) -> None:
        """Grey a spent card's buttons the way Discord dims them.

        Haven renders ``disabled: true`` buttons at 50% opacity natively (botComponents.js
        accepts the flag, the client emits the HTML attribute, the stylesheet dims it, and
        webhookEdit.js documents 'a button greyed out' as the edit use case). With no
        memory of the card's own parts, take the buttons off instead: never leave a dead
        card wearing live buttons.
        """
        if not message_id:
            return
        if buttons:
            rows = [{"type": 1, "components": [dict(b, disabled=True) for b in buttons]}]
        else:
            rows = []
        try:
            await self._request("PATCH", f"/api/webhooks/{self.token}/messages/{message_id}",
                                body={"components": rows})
        except Exception:
            logger.debug("Haven: greying spent card buttons failed", exc_info=True)

    def _schedule_card_expiry(self, key: str) -> None:
        task = asyncio.create_task(self._expire_card_later(key))
        self._expiry_tasks.add(task)
        task.add_done_callback(self._expiry_tasks.discard)

    async def _expire_card_later(self, key: str) -> None:
        await asyncio.sleep(self._card_expiry_s)
        entry = self._approval_cards.pop(key, None)
        if entry and key in self._approval_taps:
            # The gate window passed with nobody answering: dim the buttons.
            await self._disable_card_buttons(entry[0], entry[1])

    async def _resolve_approval_click(self, interaction: dict) -> None:
        """A tap on an Approve/Deny button answers exactly the gate request that card
        showed (same ``appr:<approval_id>:<choice>`` grammar as Discord's cards)."""
        parts = str(interaction.get("custom_id") or "").split(":")
        if len(parts) != 3:
            return
        _, approval_id, choice = parts
        if choice not in ("once", "session", "always", "approve", "deny"):
            return
        session_key = self._approval_taps.pop(approval_id, "")
        request_id = self._approval_requests.pop(approval_id, "")
        user = interaction.get("user") or {}
        actor = str(user.get("username") or user.get("id") or "") or None
        message_id = str(interaction.get("message_id") or "") or None
        if not session_key:
            entry = self._approval_cards.pop(approval_id, None)
            await self._disable_card_buttons(message_id or (entry[0] if entry else ""),
                                             entry[1] if entry else None)
            await self._reply_notice(message_id,
                                     "That approval card is stale — run the command again if you still need it.")
            return
        try:
            from approval import gate as approval_gate
            count = approval_gate.resolve_gateway_approval_card(
                session_key, choice, request_id,
                actor_id=actor, extra=self.config.extra)
        except Exception:
            logger.warning("Haven: approval tap resolution failed", exc_info=True)
            return
        if count:
            confirm = "⛔ Denied — the command will not run." if choice == "deny" \
                      else "✅ Approved — the command will run."
        else:
            # count == 0: already answered, wrong tier for this card, or the wait
            # timed out and the command was denied fail-closed. Never claim approval.
            logger.info("Haven: approval tap matched no waiter (approval_id=%s)", approval_id)
            confirm = "That approval has already been answered or expired — the command was not run."
        entry = self._approval_cards.pop(approval_id, None)
        await self._disable_card_buttons(message_id or (entry[0] if entry else ""),
                                         entry[1] if entry else None)
        await self._reply_notice(message_id, confirm)

    async def _resolve_confirm_click(self, interaction: dict) -> None:
        """A tap on an Approve Once / Always / Cancel slash-confirm button (grammar
        ``sc:<choice>:<confirm_id>``) resolves via ``approval.slash_confirm.resolve``."""
        parts = str(interaction.get("custom_id") or "").split(":")
        if len(parts) != 3:
            return
        _, choice, confirm_id = parts
        if choice not in ("once", "always", "cancel"):
            return
        session_key = self._slash_confirm_state.pop(confirm_id, "")
        message_id = str(interaction.get("message_id") or "") or None
        if not session_key:
            entry = self._confirm_cards.pop(confirm_id, None)
            await self._disable_card_buttons(message_id or (entry[0] if entry else ""),
                                             entry[1] if entry else None)
            await self._reply_notice(message_id, "That confirmation has expired.")
            return
        try:
            from approval import slash_confirm as slash_confirm_mod
            result_text = await slash_confirm_mod.resolve(str(session_key), str(confirm_id), choice)
        except Exception:
            logger.warning("Haven: slash-confirm tap resolution failed", exc_info=True)
            return
        entry = self._confirm_cards.pop(confirm_id, None)
        await self._disable_card_buttons(message_id or (entry[0] if entry else ""),
                                         entry[1] if entry else None)
        if result_text:
            await self._reply_notice(message_id, str(result_text))

    async def _reply_notice(self, message_id: Optional[str], text: str) -> None:
        """Best-effort threaded reply under the card the tap happened on."""
        if not message_id:
            return
        try:
            await self._request("POST", f"/api/webhooks/{self.token}",
                                body={"content": text[:1000], "reply_to": str(message_id)})
        except Exception:
            logger.debug("Haven: reply notice failed", exc_info=True)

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

    async def send(self, chat_id: str, content: str, reply_to: Optional[str] = None,
                   metadata: Optional[dict[str, Any]] = None) -> SendResult:
        if _degenerate_content(content):
            # P15: whitespace/tag-scaffolding turns spend a chain leg and (when
            # non-silent) wake the peer with nothing to act on. Refuse pre-POST.
            return SendResult(success=False, error="degenerate content: empty/whitespace or only tag scaffolding")
        last_id = None
        for index, chunk in enumerate(self._split_message(content, chat_id)):
            body: dict[str, Any] = {"content": chunk}
            if reply_to and index == 0:
                body["reply_to"] = str(reply_to)
            try:
                result = await self._request("POST", f"/api/webhooks/{self.token}", body=body, tries=2)
            except Exception as e:
                return SendResult(success=False, error=str(e))
            last_id = str(result.get("message_id") or last_id or "") or None
            if last_id:
                self._sent_ids.append(last_id)
                self._save_persisted_state()
            await asyncio.sleep(2.1)  # stay inside Haven's 30 req/min webhook budget
        return SendResult(success=True, message_id=last_id)

    async def send_typing(self, chat_id: str, metadata: Optional[dict[str, Any]] = None) -> None:
        return None  # Haven's webhook API has no typing indicator

    async def send_clarify(self, chat_id: str, question: str, choices: Optional[list], clarify_id: str,
                           session_key: str, metadata: Optional[dict[str, Any]] = None) -> SendResult:
        if not choices or len(choices) > 24:
            return await super().send_clarify(chat_id, question, choices, clarify_id, session_key, metadata)
        multi = False
        try:
            from tools.clarify_gateway import get_pending
            multi = bool(getattr(get_pending(clarify_id), "multi_select", False))
        except Exception:
            multi = False
        options = [{"label": str(choice), "value": str(index)} for index, choice in enumerate(choices)]
        options.append({"label": "Other", "value": "__other__"})
        dropdown: dict[str, Any] = {
            "type": 3, "custom_id": f"cl:{clarify_id}",
            "placeholder": question[:150], "options": options,
            "min_values": 1, "max_values": len(options),
        }
        if not multi:
            dropdown["max_values"] = 1
        body = {"content": question, "components": [{"type": 1, "components": [dropdown]}]}
        try:
            result = await self._request("POST", f"/api/webhooks/{self.token}", body=body)
        except Exception as e:
            logger.info("Haven: clarify components refused (%s); falling back to text", str(e)[:120])
            return await super().send_clarify(chat_id, question, choices, clarify_id, session_key, metadata)
        return SendResult(success=True, message_id=str(result.get("message_id") or "") or None)

    # ── exec-approval + slash-confirm cards (Discord-gateway style) ──────

    async def _send_exec_approval_prompt(self, prompt: ExecApprovalPrompt) -> SendResult:
        """Render the base's approval card as Haven button components.

        ``base.send_exec_approval`` built the shared text and the choice rows
        (``prompt.actions`` = ``(label, choice, style)``); we only map rows to
        buttons, with the Discord card grammar ``appr:<approval_id>:<choice>``
        and a bounded approval_id -> request_id map so the tap answers exactly
        the gate request this card showed (fail closed when the map forgot it).
        """
        approval_id = uuid.uuid4().hex[:12]
        buttons = []
        for label, choice, style in prompt.actions:
            buttons.append({
                "type": 2,
                # Haven styles mirror Discord's: 1 primary, 2 secondary, 3 success, 4 danger.
                "style": 4 if style == "danger" else 1,
                "label": label[:80],
                "custom_id": f"appr:{approval_id}:{choice}"[:100],
            })
        body: dict[str, Any] = {"content": prompt.text,
                                "components": [{"type": 1, "components": buttons}]}
        reply_to = str((prompt.metadata or {}).get("reply_to") or "") or None
        if reply_to:
            body["reply_to"] = reply_to
        try:
            result = await self._request("POST", f"/api/webhooks/{self.token}", body=body, tries=2)
        except Exception as e:
            # Components refused (old Haven build?): the plain-text card still lands
            # and the human can answer with /approve or /deny as before.
            logger.info("Haven: approval card components refused (%s); posting text only", str(e)[:120])
            return await self.send(prompt.chat_id, prompt.text, reply_to=reply_to, metadata=prompt.metadata)
        message_id = str(result.get("message_id") or "") or None
        if message_id:
            self._sent_ids.append(message_id)
            self._save_persisted_state()
        if prompt.session_key:
            self._bounded_note(self._approval_taps, approval_id, prompt.session_key)
        if prompt.request_id:
            self._bounded_note(self._approval_requests, approval_id, prompt.request_id)
        if message_id:
            self._bounded_card(self._approval_cards, approval_id, (message_id, buttons))
            self._schedule_card_expiry(approval_id)
        return SendResult(success=True, message_id=message_id)

    async def send_slash_confirm(self, chat_id: str, title: str, message: str,
                                 session_key: str, confirm_id: str,
                                 metadata: Optional[dict[str, Any]] = None) -> SendResult:
        """Approve Once / Always Approve / Cancel buttons for slash-command confirms
        (e.g. ``/reload mcp``). Taps resolve via ``approval.slash_confirm.resolve``."""
        buttons = [
            {"type": 2, "style": 1, "label": "Approve Once", "custom_id": f"sc:once:{confirm_id}"[:100]},
            {"type": 2, "style": 3, "label": "Always Approve", "custom_id": f"sc:always:{confirm_id}"[:100]},
            {"type": 2, "style": 4, "label": "Cancel", "custom_id": f"sc:cancel:{confirm_id}"[:100]},
        ]
        text = f"**{title}**\n\n{message}"[:MAX_MESSAGE_LENGTH]
        body = {"content": text, "components": [{"type": 1, "components": buttons}]}
        try:
            result = await self._request("POST", f"/api/webhooks/{self.token}", body=body)
        except Exception as e:
            logger.info("Haven: slash-confirm components refused (%s); posting text", str(e)[:120])
            return await self.send(chat_id, f"{title}\n\nReply /approve, /always or /cancel: {message}",
                                   metadata=metadata)
        message_id = str(result.get("message_id") or "") or None
        if message_id:
            self._sent_ids.append(message_id)
            self._save_persisted_state()
        if session_key and confirm_id:
            self._bounded_note(self._slash_confirm_state, confirm_id, session_key)
            if message_id:
                self._bounded_card(self._confirm_cards, confirm_id, (message_id, buttons))
        return SendResult(success=True, message_id=message_id)

    async def _send_attachment(self, chat_id: str, path: str, caption: str = "") -> SendResult:
        from pathlib import Path

        file_path = Path(path)
        if not file_path.exists():
            return SendResult(success=False, error=f"attachment not found: {file_path.name}")
        payload = {"content": caption} if caption else {}
        multipart = {
            "payload_json": (None, json.dumps(payload), "application/json"),
            "files[0]": (file_path.name, file_path.read_bytes(), "application/octet-stream"),
        }
        try:
            result = await self._request("POST", f"/api/webhooks/{self.token}", body=None, multipart=multipart)
        except Exception as e:
            return SendResult(success=False, error=f"Haven attachment send failed: {e}")
        return SendResult(success=True, message_id=str(result.get("message_id") or "") or None)

    async def send_image_file(self, chat_id: str, path: str, caption: str = "") -> SendResult:
        return await self._send_attachment(chat_id, path, caption)

    async def send_document(self, chat_id: str, path: str, caption: str = "") -> SendResult:
        return await self._send_attachment(chat_id, path, caption)

    async def edit_message(self, chat_id: str, message_id: str, content: str,
                           metadata: Optional[dict[str, Any]] = None) -> SendResult:
        try:
            await self._request("PATCH", f"/api/webhooks/{self.token}/messages/{message_id}",
                                body={"content": content})
        except Exception as e:
            return SendResult(success=False, error=str(e))
        return SendResult(success=True, message_id=str(message_id))

    def _split_message(self, content: str, chat_id: str) -> list[str]:
        limit = min(self.max_message_length, self.max_message_length_for_chat(chat_id))
        paragraphs = [p for p in content.split("\n") if p.strip()]
        chunks: list[str] = []
        current = ""
        for paragraph in paragraphs:
            if len(paragraph) > limit:
                if current:
                    chunks.append(current)
                    current = ""
                for start in range(0, len(paragraph), limit):
                    chunks.append(paragraph[start:start + limit])
                continue
            candidate = f"{current}\n{paragraph}" if current else paragraph
            if len(candidate) > limit:
                chunks.append(current)
                current = paragraph
            else:
                current = candidate
        if current:
            chunks.append(current)
        return chunks or [content[:limit]]

    async def get_chat_info(self, chat_id: str) -> dict[str, Any]:
        return {"name": self._channel_names.get(chat_id) or chat_id, "type": "channel", "chat_id": chat_id}


async def _standalone_send(pconfig, chat_id: str, message: str, *, thread_id: Optional[str] = None,
                           media_files: Optional[list[str]] = None, force_document: bool = False) -> dict[str, Any]:
    """Out-of-process delivery for cron jobs running apart from the gateway (send_message tool)."""
    extra = getattr(pconfig, "extra", {}) or {}
    token = str(_env_or_extra(extra, "HAVEN_TOKEN", "token") or "").strip()
    base = str(_env_or_extra(extra, "HAVEN_BASE_URL", "base_url") or "").rstrip("/")
    if not token or not base:
        return send_error("HAVEN_TOKEN and HAVEN_BASE_URL must be configured")
    chunks = [message[i:i + DEFAULT_REPLY_CHUNK] for i in range(0, len(message), DEFAULT_REPLY_CHUNK)]
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            last_id = ""
            for idx, part in enumerate(chunks):
                body = {"content": part}
                if thread_id:
                    body["thread_id"] = str(thread_id)
                for attempt in range(4):
                    response = await client.post(f"{base}/api/webhooks/{token}", json=body)
                    if response.status_code == 429:
                        retry_after = response.headers.get("Retry-After")
                        try:
                            wait = float(retry_after) if retry_after else 2.5
                        except (TypeError, ValueError):
                            wait = 2.5
                        await asyncio.sleep(min(max(wait, 2.5) * (attempt + 1), 30.0))
                        continue
                    break
                if response.status_code >= 400:
                    return send_error(f"Haven standalone send failed: HTTP {response.status_code} (chunk {idx + 1}/{len(chunks)})")
                data = json.loads(response.text or "{}")
                last_id = str(data.get("message_id") or last_id)
                if idx + 1 < len(chunks):
                    await asyncio.sleep(2.1)  # 30 requests/minute limiter
            return {"success": True, "message_id": last_id, "chunks": len(chunks)}
    except Exception as e:
        logger.debug("Haven standalone send raised", exc_info=True)
        return send_error(f"Haven standalone send failed: {e}")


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
        allowed_users_env="HAVEN_ALLOWED_USERS",
        allow_all_env="HAVEN_ALLOW_ALL_USERS",
        max_message_length=DEFAULT_REPLY_CHUNK,
        emoji="⬡",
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
