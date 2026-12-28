"""Cards and interaction layer of the Haven adapter.

Status cards, approval and confirm prompts, the choice/model/vault/update pickers, their
expiry tasks and the greyout buttons. Mixed into HavenAdapter by adapter.py. Pure move
from adapter.py: no logic edits."""


from __future__ import annotations
import logging
import asyncio
import contextlib
import re
import time
import uuid
from typing import Any, Optional
from urllib.parse import quote as _quote_url
from gateway.platforms.base import ExecApprovalPrompt, SendResult
from gateway.platforms.helpers import hash_for_log

logger = logging.getLogger(__name__)

MAX_MESSAGE_LENGTH = 4000  # Haven webhook content cap

# Markdown-link URL passthrough (Discord _format_discord_markdown_link parity): chars quote()
# must NOT escape inside the <...> target of a [label](<url>) link.

_MARKDOWN_LINK_SAFE_URL_CHARS = ":/?#[]@!$&'*+,;=%"

def _flatten_clarify_choices(choices: Optional[list]) -> list[str]:
    """Discord parity (discord/adapter.py:5527 _flatten_choice): LLMs emit dict choices
    (``[{"description": ...}]``); unwrap the first non-blank label/description/text/title
    ('name'/'value' excluded: component-shaped fields would leak raw enum values), drop
    empties, and cap at 24 — the 'Other' option keeps the dropdown within Haven's
    botComponents.js options limit (25)."""
    def _one(c):
        if c is None:
            return ""
        if isinstance(c, str):
            return c.strip()
        if isinstance(c, dict):
            for key in ("label", "description", "text", "title"):
                v = c.get(key)
                if isinstance(v, str) and v.strip():
                    return v.strip()
            return ""
        if isinstance(c, (list, tuple)):
            return " ".join(_one(x) for x in c).strip()
        return str(c).strip()
    return [s for s in (_one(c) for c in (choices or [])) if s][:24]

# ── exec-approval + slash-confirm cards (Discord-gateway style) ─────────


class CardsMixin:
    """Card, prompt and picker half of HavenAdapter: interaction resolution, expiry, greyout."""

    async def _cancel_expiry_tasks(self) -> None:
        """Cancel + drain every live card-lifecycle TTL task (approval/choice/model-
        picker/vault expiry and mid-send dim tasks, all tracked in _expiry_tasks).
        Cancelling each first, then awaiting over a snapshot, consumes the CancelledError
        so asyncio prints neither 'exception was never retrieved' nor 'Task was
        destroyed but it is pending!' during teardown."""
        for task in list(self._expiry_tasks):
            task.cancel()
        for task in list(self._expiry_tasks):
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        self._expiry_tasks.clear()

    async def _handle_interaction(self, payload: dict) -> None:
        """Button/dropdown clicks on our own messages. Custom-id grammar (shared
        with the Discord/WhatsApp gateway adapters): ``cl:<clarify_id>`` clarify
        picks, ``appr:<approval_id>:<choice>`` exec-approval taps,
        ``sc:<choice>:<confirm_id>`` slash-confirm taps, ``ch:<picker_id>``
        flat choice-picker picks, ``mp:<picker_id>`` model-picker picks, and
        ``up:<y|n>:<prompt_id>`` /update answer taps. ``vc:<code_id>`` taps on
        vault one-time-code cards only confirm the lane; the code itself comes
        back typed, consumed in the listener lane."""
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
        if custom_id.startswith("ch:"):
            await self._resolve_choice_pick(interaction)
            return
        if custom_id.startswith("up:"):
            await self._resolve_update_answer(interaction)
            return
        if custom_id.startswith("mp:"):
            await self._resolve_model_pick(interaction)
            return
        if custom_id.startswith("vc:"):
            await self._resolve_vault_code_tap(interaction)
            return
        if not custom_id.startswith("cl:"):
            logger.debug("Haven: ignoring interaction %s", hash_for_log(custom_id))
            return
        clarify_id = custom_id.split(":", 1)[1]
        values = interaction.get("values")
        fields = interaction.get("fields")
        message_id = str(interaction.get("message_id") or "") or None
        actor = self._tap_actor(interaction)
        try:
            from tools.clarify_gateway import get_pending, mark_awaiting_text, resolve_gateway_clarify
            if actor:  # a stranger's click must not answer the agent's own question
                from gateway.approval_actor import clarify_refusal, refusal_text
                refused = clarify_refusal(clarify_id, actor, extra=self.config.extra)
                if refused:
                    await self._reply_notice(message_id, refusal_text(refused))
                    return
            pending = get_pending(clarify_id)
            # Index alignment with send_clarify: the gateway stores choices RAW
            # (clarify_gateway.py _ClarifyEntry keeps list(choices) verbatim), so the
            # resolver must flatten them identically to the dropdown labels sent.
            labels = _flatten_clarify_choices(getattr(pending, "choices", None)) if pending else []
            if values:  # dropdown pick
                picks = [str(v) for v in values]
                if picks == ["__other__"]:
                    mark_awaiting_text(clarify_id)
                    # Not terminal (Slack parity): the typed answer rides text-intercept and
                    # core then retires this very card via retire_clarify_card, so the entry
                    # stays until that happens.
                    return
                self._clarify_cards.pop(clarify_id, None)  # terminal click
                resolved = [labels[int(p)] if p.isdigit() and 0 <= int(p) < len(labels) else p for p in picks]
                resolve_gateway_clarify(clarify_id, ", ".join(resolved))
            elif fields:  # modal_submit fallback form (no text boxes in normal messages)
                self._clarify_cards.pop(clarify_id, None)  # terminal click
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

    def _tap_actor(self, interaction: dict) -> Optional[str]:
        """Who clicked a button, in the id space this adapter stamps on inbound events (the Haven
        user FK; the username only when the payload carries no id). Core compares that value to the
        card's recorded requester, so an id space mismatch would deny the legitimate clicker too."""
        user = interaction.get("user") or {}
        actor = str(user.get("id") or user.get("username") or "")
        return actor or None

    async def _resolve_approval_click(self, interaction: dict) -> None:
        """A tap on an Approve/Deny button answers exactly the gate request that card
        showed (same ``appr:<approval_id>:<choice>`` grammar as Discord's cards)."""
        parts = str(interaction.get("custom_id") or "").split(":")
        if len(parts) != 3:
            return
        _, approval_id, choice = parts
        if choice not in ("once", "session", "always", "approve", "deny"):
            return
        # Read, never pop: a refused or stale tap must not consume the binding, or the card's own
        # opener could no longer answer it (the FIFO bound already reclaims forgotten cards).
        session_key = self._approval_taps.get(approval_id, "")
        request_id = self._approval_requests.get(approval_id, "")
        actor = self._tap_actor(interaction)
        message_id = str(interaction.get("message_id") or "") or None
        if not session_key:
            entry = self._approval_cards.pop(approval_id, None)
            await self._disable_card_buttons(message_id or (entry[0] if entry else ""),
                                             entry[1] if entry else None)
            await self._reply_notice(message_id,
                                     "That approval card is stale — run the command again if you still need it.")
            return
        try:
            if actor:  # an unidentified clicker cannot be checked; core still rechecks inside the settle
                from gateway.approval_actor import approval_is_list_only, approval_refusal, refusal_text
                refused = approval_refusal(session_key, actor, request_id=request_id,
                                          extra=self.config.extra, choice=choice)
                if refused:
                    # Stay silent under approvals.approvers_only: in a peer-bot room a visible
                    # refusal can itself become another bot's input. Otherwise name the opener — a
                    # webhook bot has no DM channel, so the notice is threaded under the card.
                    if not approval_is_list_only(session_key, request_id):
                        await self._reply_notice(message_id, refusal_text(refused))
                    return
            from approval.gate import resolve_gateway_approval_card
            count = resolve_gateway_approval_card(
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
        # Read, never pop (see _resolve_approval_click), and check the clicker before anything else:
        # unlike an exec-approval settle, ``resolve`` runs the pending handler with no authority check
        # of its own, so without this gate any member of the channel could run this adapter's own
        # command by tapping "Always Approve" on our card.
        session_key = self._slash_confirm_state.get(confirm_id, "")
        message_id = str(interaction.get("message_id") or "") or None
        actor = self._tap_actor(interaction)
        if not session_key:
            entry = self._confirm_cards.pop(confirm_id, None)
            await self._disable_card_buttons(message_id or (entry[0] if entry else ""),
                                             entry[1] if entry else None)
            await self._reply_notice(message_id, "That confirmation has expired.")
            return
        try:
            if actor:
                from gateway.approval_actor import refusal_text, slash_confirm_refusal
                refused = slash_confirm_refusal(str(session_key), str(confirm_id), actor,
                                               extra=self.config.extra)
                if refused:
                    await self._reply_notice(message_id, refusal_text(refused))
                    return
            from approval.slash_confirm import resolve as resolve_slash_confirm
            result_text = await resolve_slash_confirm(str(session_key), str(confirm_id), choice)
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

    async def send_clarify(self, chat_id: str, question: str, choices: Optional[list], clarify_id: str,
                           session_key: str, metadata: Optional[dict[str, Any]] = None) -> SendResult:
        # Discord parity: unwrap dict-shaped LLM choices ('Other' slot keeps the dropdown
        # inside Haven's botComponents.js options limit 25) and mirror the label-clipping
        # lesson #78115: a clipped dropdown label is unreadable, so when any choice is
        # long the numbered full text rides the content too (option label cap is
        # botComponents.js optionText:100, enforced server-side: over-long labels 400).
        choices = _flatten_clarify_choices(choices)
        if not choices or len(choices) > 24:
            return await super().send_clarify(chat_id, question, choices, clarify_id, session_key, metadata)
        multi = False
        try:
            from tools.clarify_gateway import get_pending
            multi = bool(getattr(get_pending(clarify_id), "multi_select", False))
        except Exception:
            multi = False
        options = [{"label": c if len(c) <= 100 else f"{c[:99]}…", "value": str(index)}
                   for index, c in enumerate(choices)]
        options.append({"label": "Other", "value": "__other__"})
        dropdown: dict[str, Any] = {
            "type": 3, "custom_id": f"cl:{clarify_id}",
            "placeholder": question[:150], "options": options,
            "min_values": 1, "max_values": len(options),
        }
        if not multi:
            dropdown["max_values"] = 1
        content = question
        if any(len(c) > 40 for c in choices):
            numbered = "\n".join(f"{i + 1}. {c}" for i, c in enumerate(choices))[:1500]
            content = f"{question}\n\n{numbered}"
        body = {"content": content, "components": [{"type": 1, "components": [dropdown]}]}
        try:
            result = await self._request("POST", f"/api/webhooks/{self.token}", body=body)
        except Exception as e:
            logger.info("Haven: clarify components refused (%s); falling back to text", str(e)[:120])
            return await super().send_clarify(chat_id, question, choices, clarify_id, session_key, metadata)
        mid = str(result.get("message_id") or "")
        if mid:
            # Card memory for retire_clarify_card: core rewrites the card to its
            # terminal state when the clarify ends without a selection click.
            self._bounded_card(self._clarify_cards, clarify_id, (mid, content))
        return SendResult(success=True, message_id=mid or None)

    async def retire_clarify_card(self, clarify_id: str, notice: str) -> None:
        """Rewrite a still-live clarify dropdown into a terminal, component-less card.

        Core presence-gates this surface (`retire = getattr(type(adapter),
        "retire_clarify_card", None)` at gateway/plugin_command_choice.py:59, and
        awaits it on the typed-answer lane at gateway/run_inbound.py:434) when the
        clarify ends without a selection click — the wait timed out, the session
        was reset, prose overrode the prompt, or the answer came in as text.
        Without it the dropdown stays answerable forever: taps land in
        _handle_interaction's no-op guard, but the card still looks live.
        Parity with Slack's implementation (Slack adapter.py:5766): keyed by the
        core's clarify_id (a later call can never touch a newer card), single-use
        pop BEFORE the first await (core's run_inbound.py:483 relies on that
        synchronicity), unknown/already-resolved ids are no-ops.

        Haven has no per-component "disabled" flag for select boxes like Discord's
        (the chips' grey-out path), but webhookEdit.js (grounded live from the
        haven container) replaces content AND components in one PATCH and "an
        empty list takes them off": content becomes the question plus core's
        expiry notice, components [] strips the dropdown — same terminal look as
        Slack rewriting the Block-Kit card.
        """
        target = self._clarify_cards.pop(str(clarify_id), None)
        if target is None:
            return
        message_id, question_text = target
        if not message_id:
            return
        note = str(notice or "").strip()
        new_text = f"{question_text}\n\n{note}".strip() if note else str(question_text)
        # Haven counts content in UTF-16 units (server.js content.length check).
        if sum(2 if ord(ch) > 0xFFFF else 1 for ch in new_text) > 4000:
            new_text = new_text.encode("utf-16-le")[:7800].decode("utf-16-le", errors="ignore") + "…"
        try:
            await self._request("PATCH", f"/api/webhooks/{self.token}/messages/{message_id}",
                                body={"content": new_text, "components": []})
        except Exception:
            logger.debug("Haven: retire clarify card failed", exc_info=True)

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
        # Discord parity (_observe_exec_approval_settle, Discord adapter.py:5459):
        # observe the gate request BEFORE the card ships, so a request that settles
        # while the card is in flight — text /approve landing first, a withdrawal,
        # a timeout — retires THIS card's buttons instead of leaving live buttons
        # on a dead request waiting for the expiry timer. A False from
        # observe_gateway_settle means the request already ended: dim on arrival.
        _loop = asyncio.get_running_loop()
        _card_ref: dict[str, Any] = {}
        _pending_retire: list[str] = []

        def _retire_card(reason) -> None:
            # Fires from the gate's hook, possibly off our loop: schedule threadsafe.
            def _apply():
                if not _card_ref:
                    _pending_retire.append(str(reason or "gone"))
                    return
                _approval_dim_now(approval_id, _card_ref["message_id"],
                                  _card_ref["buttons"])
            try:
                _loop.call_soon_threadsafe(_apply)
            except Exception:
                logger.debug("Haven: approval retire scheduling failed", exc_info=True)

        def _approval_dim_now(key: str, mid: str, btns) -> None:
            self._approval_cards.pop(key, None)
            task = asyncio.create_task(self._disable_card_buttons(mid, btns))
            self._expiry_tasks.add(task)
            task.add_done_callback(self._expiry_tasks.discard)

        if prompt.session_key and prompt.request_id:
            try:
                from approval.gate import observe_gateway_settle
                if not observe_gateway_settle(prompt.session_key, prompt.request_id,
                                              _retire_card):
                    _pending_retire.append("gone")  # settled already: dead-on-arrival
            except Exception:
                logger.debug("Haven: approval settle observer unavailable", exc_info=True)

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
            _card_ref.update({"message_id": message_id, "buttons": buttons})
            if _pending_retire:
                # The request ended before/while the card shipped: dim on arrival
                # instead of posting live buttons for a dead gate request.
                _approval_dim_now(approval_id, message_id, buttons)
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

    async def send_choice_picker(self, chat_id: str, title: str, choices: list,
                                 session_key: str, on_choice_selected,
                                 metadata: Optional[dict[str, Any]] = None) -> SendResult:
        """Flat pickers (/reasoning, /fast, usage-limit switch offers) as a one-row-per-
        choice dropdown, the Discord ChoicePickerView's non-interactive twin.

        Presence gate: ``gateway/slash_commands_model.py:980 _try_send_choice_picker``
        only calls this when the adapter class defines it, and counts delivery as done
        only when ``result.success`` is True — a False here hands core a clean text
        fallback, so never half-send. Contract: choices items carry ``value``/``label``/
        ``is_current``; ``on_choice_selected(chat_id, value) -> str`` is awaited with the
        chosen value, and core already stamped ``prompt_authority`` on it — authority
        lives inside the callback, no extra gating belongs here (same as cl:/sc: taps).
        """
        picked = [c for c in (choices or [])
                  if isinstance(c, dict) and str(c.get("value") or "")]
        picked = picked[:25]  # Discord select max-options cap
        if not picked:
            return SendResult(success=False, error="choice picker given no choices")
        picker_id = uuid.uuid4().hex[:12]
        lines = [line for line in str(title or "Choose one").splitlines() if line.strip()]
        if not lines:
            lines = ["Choose one"]
        text = (lines[0] + ("\n\n" + "\n".join(lines[1:]) if len(lines) > 1 else ""))[:4000]
        options = []
        for i, choice in enumerate(picked):
            label = str(choice.get("label") or choice.get("value"))
            if len(label) > 100:  # optionText:100 server cap (botComponents.js)
                label = label[:99] + "…"
            option = {"label": label, "value": str(i)}
            if choice.get("is_current"):
                option["description"] = "current"
            options.append(option)
        dropdown = {"type": 3, "custom_id": f"ch:{picker_id}"[:100],
                    "placeholder": "Select one", "options": options,
                    "min_values": 1, "max_values": 1}
        body = {"content": text, "components": [{"type": 1, "components": [dropdown]}]}
        try:
            result = await self._request("POST", f"/api/webhooks/{self.token}", body=body)
        except Exception as e:
            # No card posted: report failure, core's text fallback says it all.
            logger.info("Haven: choice-picker components refused (%s); deferring to text",
                        str(e)[:120])
            return SendResult(success=False, error=str(e)[:200])
        message_id = str(result.get("message_id") or "") or None
        if message_id:
            self._sent_ids.append(message_id)
            self._save_persisted_state()
        self._bounded_card(self._choice_state, picker_id,
                          {"callback": on_choice_selected, "choices": picked,
                           "chat_id": chat_id, "card": (message_id, dropdown)})
        task = asyncio.create_task(self._expire_choice_later(picker_id))
        self._expiry_tasks.add(task)
        task.add_done_callback(self._expiry_tasks.discard)
        return SendResult(success=True, message_id=message_id)

    async def _expire_choice_later(self, picker_id: str) -> None:
        await asyncio.sleep(self._choice_ttl_s)
        entry = self._choice_state.pop(picker_id, None)
        if entry:
            # Time passed with nobody picking: the text stays, the dropdown goes
            # (a dead option list is worse than no option list).
            await self._disable_card_buttons(entry["card"][0], None)

    async def _resolve_choice_pick(self, interaction: dict) -> None:
        """A tap on the choice-picker dropdown (``ch:<picker_id>``): option values are
        option indexes; the pop is the single-use guard (second tap = stale path)."""
        parts = str(interaction.get("custom_id") or "").split(":")
        if len(parts) != 2:
            return
        picker_id = parts[1]
        message_id = str(interaction.get("message_id") or "") or None
        entry = self._choice_state.pop(picker_id, None)
        if not entry:
            await self._disable_card_buttons(message_id, None)
            await self._reply_notice(message_id, "That choice picker has expired.")
            return
        values = interaction.get("values") or []
        result_text = ""
        try:
            picks = [str(v) for v in values if str(v).isdigit()
                     and 0 <= int(v) < len(entry["choices"])]
            if len(picks) != 1:
                result_text = ("Please pick exactly one option — nothing was changed. "
                               "Ask for it in plain words if the picker misbehaved.")
            else:
                value = str(entry["choices"][int(picks[0])].get("value"))
                callback = entry["callback"]
                out = callback(str(entry["chat_id"]), value)
                if asyncio.iscoroutine(out):
                    out = await out
                result_text = str(out or "")
        except Exception:
            logger.warning("Haven: choice-pick resolution failed", exc_info=True)
            result_text = "That choice hit an error — ask for it in plain words."
        await self._disable_card_buttons(message_id or (entry["card"][0]), None)
        if result_text:
            await self._reply_notice(message_id, result_text)

    async def send_model_picker(self, chat_id: str, providers: list,
                                current_model: str, current_provider: str,
                                session_key: str, on_model_selected,
                                metadata: Optional[dict[str, Any]] = None) -> SendResult:
        """Core gate: gateway/slash_commands_model.py:482, presence-gated at :537 via
        ``getattr(type(adapter), "send_model_picker", None)``; providers come from
        list_picker_providers (hermes_cli/model_switch_providers.py:1408) — rows carry
        ``slug``/``models`` plus optional ``model_labels`` usage chips and ``plan_line``.

        Discord's ModelPickerView is a two-step (provider dropdown -> model dropdown)
        state machine with Back/Cancel buttons; Haven has no view runtime, so flatten
        (provider, model) pairs into one dropdown on the ch: wire. Cap is the 25-option
        dropdown limit — the tail is disclosed in the text, and a tap resolves via
        ``on_model_selected(chat_id, model_id, provider_slug) -> str`` (core already
        stamped prompt_authority inside that callback). success=False hands core the
        text fallback, so never half-send.
        """
        pairs = []  # (slug, model, display, chip) in core's provider order
        for row in (providers or []):
            if not isinstance(row, dict):
                continue
            slug = str(row.get("slug") or "")
            display = str(row.get("name") or slug)
            labels = row.get("model_labels") or {}
            for model in row.get("models") or []:
                model = str(model or "")
                if model:
                    pairs.append((slug, model, display, str(labels.get(model) or "")))
        if not pairs:
            return SendResult(success=False, error="model picker given no providers")
        hidden = max(0, len(pairs) - 25)
        pairs = pairs[:25]  # dropdown option cap (botComponents.js)
        picker_id = uuid.uuid4().hex[:12]
        options = []
        for i, (slug, model, display, chip) in enumerate(pairs):
            label = f"{display} / {model}" + (f" ({chip})" if chip else "")
            if len(label) > 100:  # optionText:100 server cap
                label = label[:99] + "…"
            option = {"label": label, "value": str(i)}
            if slug == current_provider and model == current_model:
                option["description"] = "current"
            options.append(option)
        lines = ["Switch model — pick one:"]
        for row in (providers or []):
            if isinstance(row, dict) and row.get("plan_line"):
                lines.append(str(row["plan_line"]))
        if hidden:
            lines.append(f"({hidden} more models sit past the 25-option cap — "
                         "ask for one in plain words instead.)")
        text = chr(10).join(lines)[:4000]
        dropdown = {"type": 3, "custom_id": f"mp:{picker_id}"[:100],
                    "placeholder": "Select a model", "options": options,
                    "min_values": 1, "max_values": 1}
        body = {"content": text, "components": [{"type": 1, "components": [dropdown]}]}
        try:
            result = await self._request("POST", f"/api/webhooks/{self.token}", body=body)
        except Exception as e:
            logger.info("Haven: model-picker components refused (%s); deferring to text",
                        str(e)[:120])
            return SendResult(success=False, error=str(e)[:200])
        message_id = str(result.get("message_id") or "") or None
        if message_id:
            self._sent_ids.append(message_id)
            self._save_persisted_state()
        self._bounded_card(self._model_picker_state, picker_id,
                          {"callback": on_model_selected, "pairs": pairs,
                           "chat_id": chat_id, "card": (message_id, dropdown)})
        task = asyncio.create_task(self._expire_model_picker_later(picker_id))
        self._expiry_tasks.add(task)
        task.add_done_callback(self._expiry_tasks.discard)
        return SendResult(success=True, message_id=message_id)

    async def _expire_model_picker_later(self, picker_id: str) -> None:
        # Longer window than ch: pickers: choosing a model is worth mulling over.
        await asyncio.sleep(self._card_expiry_s)
        entry = self._model_picker_state.pop(picker_id, None)
        if entry:
            await self._disable_card_buttons(entry["card"][0], None)

    async def _resolve_model_pick(self, interaction: dict) -> None:
        """A tap on the model-picker dropdown (``mp:<picker_id>``): option values are
        indexes into the flattened (provider, model) pairs; the pop is the single-use
        guard, second tap takes the expired path (same choreography as ch:)."""
        parts = str(interaction.get("custom_id") or "").split(":")
        if len(parts) != 2:
            return
        picker_id = parts[1]
        message_id = str(interaction.get("message_id") or "") or None
        entry = self._model_picker_state.pop(picker_id, None)
        if not entry:
            await self._disable_card_buttons(message_id, None)
            await self._reply_notice(message_id, "That model picker has expired.")
            return
        pairs = entry["pairs"]
        values = interaction.get("values") or []
        result_text = ""
        try:
            picks = [str(v) for v in values if str(v).isdigit()
                     and 0 <= int(v) < len(pairs)]
            if len(picks) != 1:
                result_text = ("Please pick exactly one model — nothing was changed. "
                               "Ask for the switch in plain words if the picker misbehaved.")
            else:
                slug, model, _display, _chip = pairs[int(picks[0])]
                callback = entry["callback"]
                out = callback(str(entry["chat_id"]), model, slug)
                if asyncio.iscoroutine(out):
                    out = await out
                result_text = str(out or "")
        except Exception:
            logger.warning("Haven: model-pick resolution failed", exc_info=True)
            result_text = "That model pick hit an error — ask for the switch in plain words."
        await self._disable_card_buttons(message_id or (entry["card"][0]), None)
        if result_text:
            await self._reply_notice(message_id, result_text)

    async def send_vault_code_prompt(self, chat_id: str, site: str, hint: str,
                                     *, user_id: str, submit, timeout_s: float,
                                     metadata: Optional[dict[str, Any]] = None) -> SendResult:
        """One-time-code card for the vault browser sign-in
        (gateway/session_vault_code_card.py posts this when the class defines it
        and reads the outcome via _approval_send_outcome: a failed send makes
        core raise VaultPromptUnavailable, so returning success=False on POST
        failure is the clean fallback and must register nothing).

        The lane is weaker than Discord/Slack: Haven 4.31.0 has no modal or
        private input (webhookEdit.js exposes only content/components edits),
        so the code comes back as a TYPED message consumed by
        _vault_code_intercept in the listener lane. That means the code is
        briefly visible in-thread to members who can see it — accepted because
        it is a one-time code that dies with the request timeout (and the
        vault's own email/whatever delivery already told one member), and the
        only route available here. Author-bound (only the turn author's next
        code-shaped message is consumed) and the value is never journaled,
        logged, or relayed to the agent: submit() hands it straight to the
        waiting core request."""
        prompt_id = uuid.uuid4().hex[:12]
        who = str(user_id or "").strip() or "the turn author"
        head = "🔐 **Vault Needs a One-Time Code**"
        body_text = (
            f"{head}\n\n**{site}** sign-in needs the one-time code the vault just sent you."
            + (f"\n{hint}" if hint else "")
            + f"\n\nOnly **{who}** can answer: type the code as your next message. "
            "It is used once, dies when the sign-in times out, and is never relayed "
            "to the agent or logged. On this Haven server the code stays visible in "
            "chat (no private input here) — retire nothing until the card dims."
        )
        if sum(2 if ord(ch) > 0xFFFF else 1 for ch in body_text) > 4000:
            # Discord counts content in UTF-16 units: slice in units, not codepoints.
            body_text = body_text.encode("utf-16-le")[:7800].decode("utf-16-le", errors="ignore") + "…"
        buttons = [{"type": 2, "style": 1, "label": "Enter code", "custom_id": f"vc:{prompt_id}"[:100]}]
        try:
            result = await self._request("POST", f"/api/webhooks/{self.token}",
                                         body={"content": body_text,
                                               "components": [{"type": 1, "components": buttons}]})
        except Exception as e:
            return SendResult(success=False, error=f"haven: vault code card refused: {str(e)[:120]}")
        message_id = str(result.get("message_id") or "") or None
        if not message_id:
            return SendResult(success=False, error="haven: vault code card posted without message_id")
        entry = {"user_id": who, "site": str(site or ""), "channel": chat_id,
                 "card": (message_id, buttons), "submit": submit,
                 "expires_at": time.monotonic() + max(1.0, float(timeout_s))}
        self._bounded_card(self._vault_codes, prompt_id, entry)
        # Haven-side retirement mirrors the core deadline (+2s margin so a code
        # arriving right at the request timeout still submits before we dim).
        task = asyncio.create_task(self._expire_vault_code_later(prompt_id, max(1.0, float(timeout_s)) + 2.0))
        self._expiry_tasks.add(task)
        task.add_done_callback(self._expiry_tasks.discard)
        self._sent_ids.append(message_id)
        self._save_persisted_state()
        logger.info("Haven: vault code card for %s posted (author %s, ttl %.0fs)",
                    hash_for_log(chat_id), hash_for_log(who), float(timeout_s))
        return SendResult(success=True, message_id=message_id)

    def _live_vault_code(self, code_id: str):
        """The pending entry for a live (unexpired) vault code card, else None.
        The expires_at check mirrors Slack's _live_vault_code_card: a code that
        arrives after core's request.wait(timeout_s) must fail closed even when
        the dimming task has not fired yet."""
        entry = self._vault_codes.get(code_id)
        if entry is None or time.monotonic() >= entry["expires_at"]:
            return None
        return entry

    async def _resolve_vault_code_tap(self, interaction: dict) -> None:
        """Tap on the card's "Enter code" button (``vc:<code_id>``). There is no
        private input to open, so the tap only acknowledges the lane and sends
        the author to the typed step; the entry stays live until the CODE
        arrives or the request retires (submit() is the single-use authority —
        a second tap changes nothing). Non-author taps are told so; an ended
        prompt dims the card like every stale resolver above."""
        parts = str(interaction.get("custom_id") or "").split(":")
        if len(parts) != 2:
            return
        code_id = parts[1]
        message_id = str(interaction.get("message_id") or "") or None
        entry = self._vault_codes.get(code_id)
        if entry is None or time.monotonic() >= entry["expires_at"]:
            self._vault_codes.pop(code_id, None)
            await self._disable_card_buttons(message_id or (entry["card"][0] if entry else ""), None)
            if entry:
                await self._reply_notice(message_id or entry["card"][0],
                                         "That code prompt has ended — nothing was entered.")
            return
        user = interaction.get("user") or {}
        actor = str(user.get("username") or user.get("id") or "").strip()
        if actor and actor.casefold() != str(entry["user_id"]).casefold():
            await self._reply_notice(message_id or entry["card"][0],
                                     f"This code prompt belongs to **{entry['user_id']}**; "
                                     "only they can enter it.")
            return
        await self._reply_notice(message_id or entry["card"][0],
                                 "Ready — now type the code as your next message. "
                                 "It will be used once, for this sign-in only.")

    async def _expire_vault_code_later(self, code_id: str, ttl_s: float) -> None:
        await asyncio.sleep(max(0.0, ttl_s))
        entry = self._vault_codes.pop(code_id, None)
        if not entry:
            return  # consumed or superseded already: silence
        await self._disable_card_buttons(entry["card"][0], entry["card"][1])
        await self._reply_notice(entry["card"][0],
                                 "Code prompt expired — the sign-in timed out; nothing was entered.")

    async def _vault_code_intercept(self, user_id: str, content: str) -> bool:
        """Listener-lane hand-off of a typed one-time code (see the lane note in
        send_vault_code_prompt). True = this message WAS the code: the most
        recent live entry whose author matches (casefold; empty authors never
        match) got submit() and retired — dim card, toast the outcome, and the
        message stops here (never reaches handle_message, so the code is not
        journaled, echoed or logged anywhere).

        Shape gate: 4-32 chars, letters/digits/spaces/hyphens, starts and ends
        alphanumeric, and MUST contain a digit — pure words ("yes", "thanks")
        fall through as normal messages. The accepted cost is letter-only
        codes never intercepting (vault OTPs are digit-bearing). submit()
        returning False (already settled by another route, timed out, or turn
        stopped) fails closed with the ended toast either way."""
        code = (content or "").strip()
        if not code or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 -]{2,30}[A-Za-z0-9]", code):
            return False
        if not any(ch.isdigit() for ch in code):
            return False
        author = str(user_id or "").strip().casefold()
        if not author:
            return False
        code_id = None
        entry = None
        for candidate_id, candidate in self._vault_codes.items():
            if (candidate["user_id"].casefold() == author
                    and time.monotonic() < candidate["expires_at"]):
                code_id = candidate_id
                entry = candidate  # last match wins: newest prompt for this human
        if code_id is None:
            return False  # nothing live for this author: ordinary message
        self._vault_codes.pop(code_id, None)
        try:
            accepted = bool(code) and bool(entry["submit"](code))
        except Exception:
            logger.warning("Haven: vault code submit failed", exc_info=True)
            accepted = False
        code = ""
        await self._disable_card_buttons(entry["card"][0], entry["card"][1])
        await self._reply_notice(entry["card"][0],
                                 "✅ Code received — the sign-in can continue."
                                 if accepted else
                                 "That code prompt had already ended — nothing was entered.")
        logger.info("Haven: vault code hand-off resolved for author %s (accepted=%s)",
                    hash_for_log(author), accepted)
        return True

    async def send_update_prompt(
        self, chat_id: str, prompt: str, default: str = "", session_key: str = "",
        metadata: Optional[dict[str, Any]] = None) -> SendResult:
        """Yes/No card for the ``/update`` watcher when ``hermes update --gateway`` needs input.

        Presence gate: ``gateway/run_notifications_update.py:246 _forward_update_prompt``
        calls this whenever the adapter class defines it and then sets sent_buttons=True
        WITHOUT checking the result — unlike the pickers, core never falls back to text
        here, so a refused card POST must post its own text twin or the prompt would be
        stranded. Answers come back through either lane: a button tap resolves via
        _resolve_update_answer (``up:<y|n>:<prompt_id>``), a typed y/n is consumed by the
        inbound runner's _hm_write_update_response — both land in HERMES_HOME/.update_response.
        """
        prompt_text = str(prompt or "").strip()
        if not prompt_text:
            return SendResult(success=False, error="update prompt given no text")
        default_hint = f" (default: {default})" if default else ""
        head = "☤ **Update Needs Your Input**"
        body_text = f"{head}\n\n{prompt_text}{default_hint}"
        if sum(2 if ord(ch) > 0xFFFF else 1 for ch in body_text) > 4000:
            # Discord counts content in UTF-16 units: slice in units, not codepoints
            # (a codepoint slice of astral text would still overrun the 4000 cap).
            body_text = body_text.encode("utf-16-le")[:7800].decode("utf-16-le", errors="ignore") + "…"
        prompt_id = uuid.uuid4().hex[:12]
        buttons = [
            {"type": 2, "style": 3, "label": "Yes", "custom_id": f"up:y:{prompt_id}"[:100]},
            {"type": 2, "style": 4, "label": "No", "custom_id": f"up:n:{prompt_id}"[:100]},
        ]
        body = {"content": body_text, "components": [{"type": 1, "components": buttons}]}
        try:
            result = await self._request("POST", f"/api/webhooks/{self.token}", body=body)
        except Exception as e:
            # Card refused: core already marked the prompt 'button-delivered', so a
            # silent False would strand it — post the plain-text twin ourselves; the
            # inbound typed-y/n lane answers it exactly like the card lane.
            logger.info("Haven: update-prompt card refused (%s); text twin posted", str(e)[:120])
            plain = f"☤ Update needs your input\n\n{prompt_text}{default_hint}\n\nReply y (yes) or n (no)."
            return await self.send(chat_id=chat_id, content=plain[:3900], metadata=metadata)
        message_id = str(result.get("message_id") or "") or None
        if message_id:
            self._sent_ids.append(message_id)
            self._save_persisted_state()
        self._update_prompt_id = prompt_id
        self._update_card = (message_id, buttons) if message_id else None
        logger.info("Haven: /update prompt card posted (session %s)", session_key or "-")
        return SendResult(success=True, message_id=message_id)

    async def _resolve_update_answer(self, interaction: dict) -> None:
        """A tap on the /update card's Yes/No button (``up:<y|n>:<prompt_id>``): the answer
        is written atomically to HERMES_HOME/.update_response for the detached update
        process to pick up (Telegram _handle_update_prompt_callback parity). The
        id-match check is the single-use guard: a card from an earlier /update, or one
        left over from before a restart, answers nothing."""
        parts = str(interaction.get("custom_id") or "").split(":")
        if len(parts) != 3 or parts[1] not in ("y", "n"):
            return
        answer, card_id = parts[1], parts[2]
        message_id = str(interaction.get("message_id") or "") or None
        current = getattr(self, "_update_prompt_id", None)
        if current is not None and (not current or card_id != current):
            entry = self._update_card
            await self._disable_card_buttons(message_id or (entry[0] if entry else ""), None)
            await self._reply_notice(
                message_id, "That update prompt was already answered or is stale — run /update again if you still need it.")
            return
        user = interaction.get("user") or {}
        actor = str(user.get("username") or user.get("id") or "") or None
        if actor:
            try:
                from gateway.approval_actor import refusal_text as _refusal_text, update_prompt_refusal
                requester = update_prompt_refusal(actor, extra=self.config.extra)
            except Exception:
                requester = None
            if requester:
                await self._reply_notice(message_id,
                                         _refusal_text(requester)[:300] if requester else "")
                return
        try:  # the answer reaches the updater first: a failed write leaves the card answerable
            from hermes_constants import get_hermes_home
            response_path = get_hermes_home() / ".update_response"
            tmp = response_path.with_suffix(".tmp")
            tmp.write_text(answer, encoding="utf-8")
            tmp.replace(response_path)
        except Exception as exc:
            logger.error("Haven: update-response write failed: %s", exc)
            return
        self._update_prompt_id = ""  # answered: no card answers again until the next prompt
        word = "yes" if answer == "y" else "no"
        entry = self._update_card
        self._update_card = None
        await self._disable_card_buttons(message_id or (entry[0] if entry else ""), None)
        await self._reply_notice(message_id, f"Update answer sent: {word}")

    def format_tool_preview(self, preview) -> str:
        """Clickable truncated-URL preview (Discord adapter.py:706 + _format_discord_markdown_link
        :62 parity): core's verbose progress line ships preview.text, a cut-down URL that base
        renders as dead plain text. A preview carrying a real url stays a link via the
        [label](<url>) form; the angle brackets stop the client unfurling an embed card."""
        url = getattr(preview, "url", None)
        text = str(getattr(preview, "text", "") or "")
        if not url:
            return text
        label = text.replace("]", "\\]")
        return f"[{label}](<{_quote_url(str(url), safe=_MARKDOWN_LINK_SAFE_URL_CHARS)}>)"
