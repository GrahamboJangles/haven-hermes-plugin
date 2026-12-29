"""Outbound webhook HTTP: request lane, token/chain routing, signature check (modularization, Jarvis side).

Extracted verbatim from adapter.py: _token_for, _chain_header, _request (shared
webhook-lane rate limiter + fallback-server rotation + post-send failure contract),
_verify_signature, and the _WEBHOOK_MIN_GAP pacing floor.

The httpx import is guarded exactly like adapter.py's (check_haven_requirements()
gates real use; the module must stay importable for plugin discovery when httpx
is absent).

Loader constraint (verified): the plugin is imported as a package
(``__init__.py`` does ``from .adapter import register``), so sibling modules
must be imported via relative imports.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import time
from typing import Any, Optional

try:
    import httpx
except ImportError:  # gated by check_haven_requirements(); keep importable for discovery
    httpx = None

logger = logging.getLogger(__name__)

_WEBHOOK_MIN_GAP = 2.1  # 30 req/min webhook lane -> shared pacing floor


class WebhookHttpMixin:
    """HTTP methods for HavenAdapter (see module docstring)."""

    def _token_for(self, chat_id: str) -> str:
        """The token that can post into this channel.

        A webhook bot is bound to one channel per token, so a configured board
        channel uses its own row and token; every other channel uses the normal one.
        """
        for ch in getattr(self, "extra_channels", []):
            if ch["code"] and str(chat_id) == ch["code"]:
                return ch["token"]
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

    def _check_nonce(self, nonce: str) -> bool:
        """Candidate 3: bounded nonce dedup. Returns True if the nonce has NOT been seen."""
        if not hasattr(self, "_seen_nonces"):
            self._seen_nonces = set()
        if nonce in self._seen_nonces:
            return False
        self._seen_nonces.add(nonce)
        if len(self._seen_nonces) > 10000:
            self._seen_nonces = {nonce}
        return True