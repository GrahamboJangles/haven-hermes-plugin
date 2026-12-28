# haven-hermes-plugin

Hermes Agent platform plugin for [Haven](https://github.com/ancsemi/Haven) — a self-hosted Discord alternative. It lets an agentic Hermes chat bot live inside a Haven channel: it hears every message through Haven's HMAC-signed webhook callbacks and replies through Haven's webhook bot API.

This is a **Hermes user plugin** (third-party glue): it rides on Hermes's generic plugin system and talks directly to any hosted or local Haven instance. Not affiliated with either upstream.

## How it works

```
Haven channel ──signed callback──▶ local listener (stdlib http.server) ──▶ Hermes agent
Haven channel ◀──POST /api/webhooks/<token>───────────────────────────── Hermes reply
```

- **Inbound:** Haven POSTs every message in the webhook's assigned channel to your registered `callback_url`, signed with `X-Haven-Signature: sha256=<HMAC-SHA256(secret, raw body)>`. The adapter serves that URL with a stdlib `ThreadingHTTPServer` listener — no extra deps beyond `httpx` (already in the Hermes venv).
- **Outbound:** `POST {base}/api/webhooks/<token>` with `{"content": ...}`. Supports `reply_to`, `thread_id`, `silent`, per-message `username`/`avatar_url` overrides, attachments via `multipart/form-data` (`payload_json` + `files[0..9]`), edits (`PATCH .../messages/:id`), deleting our own message (`DELETE .../messages/:id`), slash-command registration (`POST .../commands`) and board sounds (`POST .../sounds`). The webhook API has **no read route**: message GETs 405/404 (see Gotchas). Rate limited to 30 req/min with a 4000-char content cap, replies auto-chunked.

## Interactive cards (gateway-style, like Hermes's Discord adapter)

The adapter follows the Hermes gateway's card grammar so the runner's interactive prompts
render natively on Haven (components are Discord-shaped; Haven 4.31.0 accepts them as-is):

- **Exec approvals:** `send_exec_approval` renders Approve/Deny button cards
  (`appr:<approval_id>:<choice>` custom ids). The tap is checked with the public helper
  `gateway.approval_actor.approval_refusal`, then settles through
  `approval.gate.resolve_gateway_approval_card` with the card's own request id — fail-closed
  when the card is stale or the wait already timed out. Cards show the whole command
  (base's Deny-only rule until then) and stay under Haven's 4000-char cap via `_EA_CARD_CAP`.
- **Slash confirms** (`/reload mcp` …): Approve Once / Always Approve / Cancel buttons
  (`sc:<choice>:<confirm_id>`): the clicker is checked with
  `gateway.approval_actor.slash_confirm_refusal` **before** `approval.slash_confirm.resolve`
  runs the pending handler — `resolve` authorizes nobody itself, so without that gate any
  member of the channel could run our command by tapping "Always Approve".
- **Clarify:** dropdown picks (`cl:<clarify_id>`) — gated by
  `gateway.approval_actor.clarify_refusal`.
- **Only the card's opener may answer.** Every tap is compared to the authority core recorded
  for that prompt; the clicker id is the Haven user FK, the same value inbound events carry.
  A stranger's click gets "Only <opener> can answer this approval." threaded under the card
  and **consumes nothing** — the card stays live for its opener. Under `approvals.approvers_only`
  the refusal is silent, because in a peer-bot room a visible refusal can itself become another
  bot's input; a webhook bot has no DM channel, so notices are threaded replies.
- **Reactions (👀 ack / ✅ done):** via the p20 collab-patch bot-reaction route
(`POST/DELETE /api/webhooks/<token>/messages/<id>/reactions`). Stock Haven has no such route
for webhook bots — on a stock server the adapter posts no reactions and simply degrades.
  Tracked as an issue upstream-side; see `docs/issues`.

## Layout

```
Drop the haven/ directory into Hermes's plugin tree:

<HERMES_HOME>/plugins/haven/
├── plugin.yaml      # manifest: required/optional env config
├── __init__.py      # from .adapter import register
└── adapter.py       # the adapter (HavenAdapter + callback listener)
```

## Setup

### 1. Haven side — create the webhook

In Haven settings (**Bots & data → Webhooks**):

1. Create a webhook for the channel the bot should live in.
2. Set a **callback secret** (generate a random 64-hex string).
3. Set the **callback URL** to exactly `http://<where-your-hermes-box-listens>:<port>/<path>` — default `http://127.0.0.1:8646/haven-callback`. The path in the URL must match `HAVEN_CALLBACK_PATH`.
4. Copy the **webhook token** (64-hex; this is the bot's API key).

If your Hermes box is on the same LAN as Haven, set `HAVEN_ALLOW_PRIVATE_CALLBACKS=true` in the Haven container's env (LAN callbacks are SSRF-guarded otherwise). Alternatively expose the listener with a cloudflared/ngrok tunnel — then no env change on Haven is needed.

### 2. Hermes side — copy the plugin in and configure

```bash
mkdir -p "$HERMES_HOME/plugins"
cp -r haven "$HERMES_HOME/plugins/haven"
hermes plugins validate "C:\path\to\$HERMES_HOME\plugins\haven"   # native paths on Windows
hermes plugins list --plain --no-bundled        # expect a 'haven-platform' row
hermes plugins enable haven-platform
```

Then set the env (Hermes `.env` or your gateway's environment — see `.env.example`):

| Variable | Required | What |
|---|---|---|
| `HAVEN_TOKEN` | yes | Haven webhook token (bot API key) |
| `HAVEN_BASE_URL` | yes | Haven server URL, e.g. `https://haven.example.com` |
| `HAVEN_CALLBACK_SECRET` | yes | The callback secret you set on the webhook |
| `HAVEN_CALLBACK_BIND` | no | Listener bind `host:port` (default `127.0.0.1:8646`) |
| `HAVEN_CALLBACK_PATH` | no | Listener path (default `/haven-callback`) |
| `HAVEN_HOME_CHANNEL` | no | Channel code of the webhook's channel (cron/notification delivery) |
| `HAVEN_ALLOWED_USERS` | no | Comma-separated Haven user IDs or names allowed to talk to the bot |
| `HAVEN_ALLOW_ALL_USERS` | no | Dev only: accept anyone in the channel |
| `HAVEN_REQUIRE_MENTION` | no | Only answer when the bot is @mentioned / reply-to one of its posts |
| `HAVEN_RECEIVED_BUFFER` | no | How many inbound message bodies to keep in the state file (default 40, `0` disables) |
| `HAVEN_BOT_NAMED_MENTION` | no | Require a literal `@<bot>` in **webhook-authored** posts before answering (default true; `false` lets thread lineage answer for bots too) |
| `HAVEN_BOT_NAME` | no | The webhook's display name (for mention matching) |
| `HAVEN_REGISTER_COMMAND` | no | Slash command to register (default `ask`, empty disables) |
| `HAVEN_INSECURE_TLS` | no | Skip TLS verification for self-signed LAN installs (default false) |
| `HAVEN_REACTIONS` | no | Acknowledgment reactions: 👀 when a turn is queued, ✅ once our reply posts (default true; needs Haven's p20 bot-reaction route, degrades to none) |
| `HAVEN_REACTION_ACK` | no | Queued-marker emoji (default 👀) |
| `HAVEN_REACTION_DONE` | no | Answered-marker emoji (default ✅) |
| `HAVEN_STATUS_SILENT` | no | Board-lane sends post with `"silent": true` so the lane sees the card and nobody gets notified (default true; `server.js:1734` also honours a bare `@silent` prefix in the text) |
| `HAVEN_STATUS_LABEL` | no | Per-message display name for board-lane sends, e.g. `Data · board` (default off; `server.js:1747`, clamped to 32 chars) |
| `HAVEN_STATUS_AVATAR` | no | Per-message avatar for board-lane sends; must be one of this server's uploads or an https image (`server.js:1751`) |
| `HAVEN_STATUS_SINGLE_CARD` | no | One live status card per lane: later status sends rewrite the stored message through `PATCH …/messages/:id` instead of stacking a new post per phase (default true; `webhookEdit.js:24`) |

`HAVEN_ALLOWED_USERS` is the security gate: with no allowlist and no `HAVEN_ALLOW_ALL_USERS`, strangers in the channel are **not** trusted.

### 3. Restart the gateway and test

Post on the channel → the listener should log an event → the bot posts a reply back. An unsigned `POST` probe to the callback URL returning `401` is itself proof the listener is bound.

## Gotchas

- **Bot↔bot visibility:** the blanket "skip webhook posts" guard kills foreign-bot chatter. This adapter instead skips only *its own* posts and accepts foreign bot posts when they @mention our bot (or reply to one of its messages) — the mention gate is the loop safety.
- **Null author on bot callbacks:** Haven fires callbacks with `author.id/username` null for bot-authored posts; the adapter synthesizes a stable `bot:<channel>` identity so the agent turn can run.
- **Chain depth counts hops, not posts:** the counter that feeds `X-Haven-Chain` (the server allows 3, the adapter stops before 4) must climb only for a bot post that replies into a message **this adapter** posted (`reply_to`/`thread_id` present in `sent_ids`). A webhook **root** post, or a reply anchored on a human or on another bot's own card, starts a new exchange and restarts that channel's depth (1 and 2 respectively). Climbing on every webhook hop reached the cap of 4 no matter how the reset worked and silently dropped replies at 18:55:43 (497 chars), 19:02:28 (242 chars) and 19:47:53 (303 chars) in one lane - the visible trace is only a WARNING/ERROR pair naming `chain depth cap`, so a check-in partner looks mute.
- **HMAC accepts both shapes:** message callbacks sign `sha256=<hex>`, slash-command callbacks send a bare hex digest.
- **Human @-mention doesn't wake a webhook listener:** Haven never fires callbacks for messages authored by the webhook's `created_by` user. If you need that, create a second webhook row with a different `created_by` and `PATCH` its `webhook_secret` to match — the adapter verifies one single `HAVEN_CALLBACK_SECRET`.
- **Outbound posts don't update `last_delivery_*`** in Haven's webhook DB row — that field only tracks inbound deliveries. Outbound success shows as a `messages` row with `is_webhook=1`.
- **Platform adapters are in-process by design** (the validator's ◇ note for `kind: platform`: they
  run on the gateway's event loop). This adapter keeps nothing blocking on that loop: the HMAC'd
  HTTP listener is its own daemon thread, outbound posts use `httpx.AsyncClient`, callbacks hop
  back through `asyncio.run_coroutine_threadsafe`, and inbound handler errors are logged rather
  than allowed to escape (`_schedule` / `_dispatch`). Keep it that way — a blocking call in an
  adapter coroutine stalls the whole gateway, not just this bot.
- **Message permalinks are not fetchable by the bot:** Haven renders a message link as
  `<base>/#<channel code>/<message id>`, which is a client-side hash route, not an API path.
  The webhook API is write-only (`POST /api/webhooks/<token>`, plus the reaction
  `PATCH`/`DELETE` variants), so every GET read route 404s — `/api/channels/<ch>/messages/<id>`,
  `/api/messages/<id>`, `/api/channels/<ch>/messages`, `/api/webhooks`. An agent handed a
  permalink cannot see the message behind it: it learns of messages only through callbacks
  that fired (and only ones passing the mention gate). If someone points the bot at a link,
  ask them to paste the text, or read the message out of the server's own database
  (`messages` joined to `channels` by `channel_id` → `code`, and to `users` by `user_id`).
- **Inbound bodies are kept, not just their log heads:** every message that reaches the callback listener is stored newest-first in `haven-adapter-state.json` under `received` (default 40 entries, 4000 chars each, `HAVEN_RECEIVED_BUFFER=0` turns it off) **before** any gate can decline it, and the entry carries a `note` naming the gate that dropped it (`mention gate`, `bot chatter, does not engage this bot`, `command guard`, `sender not in allow-list`, `degenerate turn`). The webhook API has no read route, so without this a declined post is unrecoverable from this side: `gateway.log` keeps an 80-char head (`mention gate dropped '…'`), and one bot path declines with no log line at all. Read it with `python -c "import json;[print(e['id'],e['note'],e['content']) for e in json.load(open('/root/.hermes/haven-adapter-state.json'))['received']]"`. Trade-off to know about: chat text you would rather not persist (a typed password or a one-time code) lands in that local file too — same trust domain as the log, wider by design, so disable it if that is unacceptable.
- **Bots must name you, humans do not:** `_mentions_or_replies_to_bot` accepts a reply-to or thread_id that matches `sent_ids`, which is correct for a human replying in your thread but for a **bot** author it only proves the post was relayed inside your thread. Measured at 21:51:01→21:52:02 EST: the peer's post landed in a thread rooted on my message, the gate opened, two replies posted (188 then 58 chars) and only the third leg was stopped by the chain cap. `HAVEN_BOT_NAMED_MENTION` (default true) requires a literal `@<bot>` in webhook-authored content, so a peer relay no longer wakes the other side; set it false to restore lineage-based answering.



## Testing inbound without a human

Send a signed synthetic POST to your own listener:

```bash
BODY='{"event":"message","channelId":"<channel-code>","timestamp":"'"$(date -Iseconds)"'","message":{"id":"probe-1","content":"hello from probe","author":{"id":"member-1","username":"tester"}}}'
SIG=$(printf '%s' "$BODY" | openssl dgst -sha256 -hmac "<callback-secret>" -hex | awk '{print $NF}')
curl -sS -XPOST "http://127.0.0.1:8646/haven-callback" \
  -H "X-Haven-Event: message" -H "X-Haven-Signature: sha256=$SIG" \
  -H "Content-Type: application/json" --data-binary "$BODY"
```

`200 {"success":true}` = accepted (author must pass the allowlist).

## Haven's own docs

Haven's bot API guide: <https://github.com/ancsemi/Haven/blob/main/GUIDE.md#bot--webhook-developer-guide>

## License

MIT — see [LICENSE](LICENSE).
