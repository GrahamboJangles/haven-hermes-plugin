"""The stdlib callback listener for the Haven adapter.

ThreadingHTTPServer in its own thread: HMAC signature check, then the adapter's async
dispatch is scheduled back on the gateway event loop. Pure move from adapter.py."""


from __future__ import annotations
import logging
import contextlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

DEFAULT_BIND = "127.0.0.1:8646"

DEFAULT_PATH = "/haven-callback"

_TRUTHY = {"1", "true", "yes", "on"}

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
                # Candidate #3: the server echoes the originating chain depth so the
                # adapter reads the true depth instead of counting legs in memory.
                _depth = self.headers.get("X-Haven-Chain")
                if _depth and isinstance(payload, dict):
                    try:
                        payload["_chain_depth"] = int(_depth)
                    except ValueError:
                        pass
                # Candidate 3: timestamp + nonce replay protection
                if isinstance(payload, dict):
                    import time as _time
                    from datetime import datetime, timezone
                    _ts = payload.get("timestamp")
                    _nonce = payload.get("nonce")
                    if _ts:
                        try:
                            _dt = datetime.fromisoformat(_ts.replace("Z", "+00:00"))
                            _age = _time.time() - _dt.timestamp()
                            if _age > 300:
                                logger.warning("Haven: rejected callback with a stale timestamp")
                                return self._reply(401, {"error": "stale timestamp"})
                        except Exception:
                            pass
                    if _nonce:
                        if not adapter._check_nonce(_nonce):
                            logger.warning("Haven: rejected callback with a replayed nonce")
                            return self._reply(401, {"error": "replayed nonce"})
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
