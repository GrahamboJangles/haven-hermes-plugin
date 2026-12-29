"""Golden behaviour test for the attachment funnel and the dropdown pickers.

Run:  python tests/test_media_and_dropdown_behaviour.py   (from the repo root)

The shared guard in this directory is structural (strings and AST over every
root module). This file is the behavioural half: it pins what the collapsed
media funnel and _resolve_dropdown_pick must DO, so a future refactor that
renames a keyword, drops the single-use pop, or rewords a user-visible notice
fails here instead of in the chat channel.

Expectations are literals on purpose. They came from the pre-collapse code at
main `e39817e`, verified by a two-tree comparison probe
(~/.hermes/skills/haven-collab-plugin/scripts/probe_collapse.py), so this test
does not need a git ref pair and can run in CI or in a cron sweep.

Needs the Hermes environment to import the adapter (gateway.platforms.base)
and httpx for the one real multipart case; prints SKIP and exits 0 when either
is missing, so a bare checkout does not fail.
"""
import asyncio
import importlib.util
import sys
from pathlib import Path

try:
    import httpx  # noqa: F401
except ImportError:
    print("SKIP test_media_and_dropdown_behaviour: httpx not installed")
    sys.exit(0)

PKG = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("haven_pkg", PKG / "__init__.py",
                                              submodule_search_locations=[str(PKG)])
PKG_MOD = importlib.util.module_from_spec(SPEC)
sys.modules["haven_pkg"] = PKG_MOD
try:
    SPEC.loader.exec_module(PKG_MOD)
    Adapter = PKG_MOD.adapter.HavenAdapter
    Cards = PKG_MOD.cards.CardsMixin
except ImportError as exc:
    print(f"SKIP test_media_and_dropdown_behaviour: cannot import adapter ({exc})")
    sys.exit(0)

import logging  # noqa: E402

# The raise-callback case is supposed to log a warning with exc_info; silence it
# so the PASS list stays readable.
logging.getLogger("haven_pkg").setLevel(logging.CRITICAL)

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402

SENT = []


class Stub(BaseHTTPRequestHandler):
    def log_message(self, *args):
        return None

    def _respond(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        body = raw.decode("utf-8", "replace")
        ctype = self.headers.get("Content-Type", "")
        m = re.search(r"boundary=([^\r\n]+)", ctype)
        if m:
            body = body.replace(m.group(1), "BOUNDARY")
        else:
            bnd = re.search(r"--([0-9a-f]{16,})", body)
            if bnd:
                body = body.replace(bnd.group(1), "BOUNDARY")
        SENT.append((self.command, self.path, body[:400]))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"message_id": 700 + len(SENT)}).encode())

    do_POST = _respond
    do_PATCH = _respond


def build_adapter(base_url):
    a = Adapter.__new__(Adapter)
    a.token, a.board_token, a.board_channel = "TOK", "", ""
    a.status_silent, a.status_label, a.status_single_card = True, "", True
    a.base_url = base_url
    a._client = httpx.AsyncClient(timeout=5.0)
    a._servers = [("TOK", base_url, "sec")]
    a._active, a._next_webhook_at = 0, 0.0
    a._chain_legs, a._chain_last_hop, a._sent_ids = {}, {}, []
    a._status_cards, a._reacted = {}, {}
    a._choice_state, a._model_picker_state, a._approval_cards, a._approval_taps = {}, {}, {}, {}
    a.max_message_length, a.home_channel = 2000, "6fd9876d"
    a._save_persisted_state = lambda: None
    return a


def test_funnel_passes_only_the_trio():
    """Unknown extras must stay swallowed; only file_name/reply_to/metadata reach
    _send_attachment, with the per-verb path forwarded positionally."""
    seen = []

    async def fake(chat_id, path, caption, *, file_name, reply_to, metadata):
        seen.append((chat_id, path, caption, file_name, reply_to, metadata))

    a = build_adapter("http://127.0.0.1:1")
    a._send_attachment = fake
    cases = [
        (a.send_image_file(chat_id="c", image_path="p.png", caption="cap",
                           file_name="named.png", reply_to="42", metadata={"thread_id": "7"}), "p.png"),
        (a.send_document(chat_id="c", file_path="d.pdf", caption=None), "d.pdf"),
        (a.send_video(chat_id="c", video_path="v.mp4", is_voice=True, bogus="swallowed"), "v.mp4"),
        (a.send_voice(chat_id="c", audio_path="a.ogg", is_voice=True), "a.ogg"),
    ]
    for coro, path in cases:
        asyncio.run(coro)
    assert len(seen) == 4, f"expected 4 funnel calls, got {len(seen)}"
    assert [c[1] for c in seen] == ["p.png", "d.pdf", "v.mp4", "a.ogg"], seen
    assert seen[0][3:6] == ("named.png", "42", {"thread_id": "7"}), seen[0]
    assert seen[1][3:6] == (None, None, None), seen[1]
    assert all(c[3:6] == (None, None, None) for c in seen[2:]), \
        "unknown extras (is_voice=, bogus=) must not reach _send_attachment"
    return "4 verbs, trio only, extras swallowed"


def test_funnel_uploads_real_multipart():
    """One end-to-end case: the payload_json and the file part must both ride
    /api/webhooks/<token>."""
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Stub)
    port = srv.server_address[1]
    import threading
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    sample = Path(__file__).resolve()
    a = build_adapter(f"http://127.0.0.1:{port}")
    r = asyncio.run(a.send_document(chat_id="6fd9876d", file_path=str(sample),
                                    caption="doc cap", file_name="golden.txt"))
    srv.shutdown()
    assert r.success, r.error
    assert len(SENT) == 1, SENT
    method, path, body = SENT[0]
    assert (method, path) == ("POST", "/api/webhooks/TOK"), (method, path)
    assert '"content": "doc cap"' in body, body
    assert 'name="files[0]"; filename="golden.txt"' in body, body
    return "multipart upload reaches the webhook route"


def test_dropdown_resolvers_golden():
    """Every branch of the shared dropdown body, for both kinds."""
    greyed, notices = [], []

    async def grey(mid, comp):
        greyed.append((mid, comp))

    async def notice(mid, text):
        notices.append((mid, text))

    def entry(kind, mode=None):
        def cb2(chat_id, value):
            if mode == "raise":
                raise ValueError("callback exploded")
            if mode == "coro":
                async def inner():
                    return f"chosen {value}"
                return inner()
            if mode == "none":
                return None
            return f"got {value}"

        def cb3(chat_id, model, slug):
            if mode == "raise":
                raise ValueError("callback exploded")
            return f"{slug}:{model}"
        if kind == "ch":
            return {"choices": [{"value": "alpha"}, {"value": "beta"}], "callback": cb2,
                    "chat_id": "6fd9876d", "card": ["99", "comp"]}
        return {"pairs": [("provider-one", "model-one", "disp", "chip")], "callback": cb3,
                "chat_id": "6fd9876d", "card": ["98", "comp"]}

    a = build_adapter("http://127.0.0.1:1")
    a._disable_card_buttons = grey
    a._reply_notice = notice
    a._choice_state, a._model_picker_state = {}, {}

    CH, MP = "That choice picker has expired.", "That model picker has expired."
    CH_ONE = ("Please pick exactly one option — nothing was changed. "
              "Ask for it in plain words if the picker misbehaved.")
    MP_ONE = ("Please pick exactly one model — nothing was changed. "
              "Ask for the switch in plain words if the picker misbehaved.")
    CH_ERR, MP_ERR = ("That choice hit an error — ask for it in plain words.",
                      "That model pick hit an error — ask for the switch in plain words.")

    def resolve(kind, custom, values, mid="55", mode=None, expired=False):
        greyed.clear(), notices.clear()
        state = a._choice_state if kind == "ch" else a._model_picker_state
        state.clear()
        if not expired:
            state["9"] = entry(kind, mode)
        payload = {"custom_id": custom, "values": values}
        if mid is not None:
            payload["message_id"] = mid
        coro = a._resolve_choice_pick(payload) if kind == "ch" else a._resolve_model_pick(payload)
        asyncio.run(coro)
        return tuple(greyed), tuple(notices), sorted(state)

    # Each expected value is one parenthesized 3-tuple. Note the parentheses:
    # `assert x == a, b, c` parses as `assert (x == a, b, c)` and the trailing
    # elements become assert *messages*, i.e. the check would never run.
    CASES = [
        (("ch", "ch:9", ["1"]),
         (("55", None),), (("55", "got beta"),), []),
        (("ch", "ch:9", ["0", "1"]),
         (("55", None),), (("55", CH_ONE),), []),
        (("ch", "ch:9", ["x"]),
         (("55", None),), (("55", CH_ONE),), []),
        (("ch", "ch:9", []),
         (("55", None),), (("55", CH_ONE),), []),
        (("ch", "ch:9", ["0"], "55", None, True),
         (("55", None),), (("55", CH),), []),
        (("ch", "9", ["0"]),
         (), (), ["9"]),
        (("ch", "ch:9", ["0"], "55", "raise"),
         (("55", None),), (("55", CH_ERR),), []),
        (("ch", "ch:9", ["0"], "55", "coro"),
         (("55", None),), (("55", "chosen alpha"),), []),
        (("ch", "ch:9", ["0"], "55", "none"),
         (("55", None),), (), []),
        (("ch", "ch:9", ["0"], None),
         (("99", None),), ((None, "got alpha"),), []),
        (("mp", "mp:9", ["0"]),
         (("55", None),), (("55", "provider-one:model-one"),), []),
        (("mp", "mp:9", ["0"], "55", None, True),
         (("55", None),), (("55", MP),), []),
        (("mp", "mp:9", ["0"], "55", "raise"),
         (("55", None),), (("55", MP_ERR),), []),
        (("mp", "mp:9", ["1"]),
         (("55", None),), (("55", MP_ONE),), []),
    ]
    for args, *expected in CASES:
        got = resolve(*args)
        assert got == tuple(expected), f"{args}: {got}"
    return f"{len(CASES)} resolver branches match the pre-collapse strings"


def test_pickers_are_single_use():
    """The pop is the guard: a second tap on the same picker_id takes the expired
    path and calls the callback once at most."""
    hits = []

    async def noop_greyout(mid, comp):
        return None

    async def noop_notice(mid, text):
        return None

    a = build_adapter("http://127.0.0.1:1")
    a._disable_card_buttons = noop_greyout
    async def record(chat_id, value):
        hits.append(value)
        return "ok"
    a._choice_state = {"9": {"choices": [{"value": "alpha"}], "callback": record,
                             "chat_id": "c", "card": ["99", None]}}
    a._reply_notice = noop_notice
    asyncio.run(a._resolve_choice_pick({"custom_id": "ch:9", "values": ["0"], "message_id": "55"}))
    asyncio.run(a._resolve_choice_pick({"custom_id": "ch:9", "values": ["0"], "message_id": "55"}))
    assert len(hits) == 1, f"callback ran {len(hits)} times, must run once"
    return "second tap takes the expired path"


def main():
    for fn in (test_funnel_passes_only_the_trio, test_funnel_uploads_real_multipart,
               test_dropdown_resolvers_golden, test_pickers_are_single_use):
        print(f"PASS {fn.__name__}: {fn()}")
    print("4 media/dropdown behaviour tests OK")


if __name__ == "__main__":
    main()
