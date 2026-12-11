"""Experimental Telegram long-polling adapter."""

import json
from typing import Any
from .core import Bridge, BridgeError
from .feed import ApprovalFeed, format_lines, parse_limits, ref_call, render


class TelegramSink:
    platform = "telegram"

    def __init__(self, bridge: Bridge, bot: Any):
        self.bridge, self.bot = bridge, bot

    async def pending(self, task_id: str, lines: list[tuple[str, str]]) -> None:
        from telegram import InlineKeyboardButton, InlineKeyboardMarkup

        tasks = await self.bridge.client.tasks(state="TASK_STATE_AUTH_REQUIRED")
        task = next((t for t in tasks if t["id"] == task_id), None)
        if task is None:
            return
        for platform, channel, user_id, agent, handle in self.bridge.bindings():
            if platform != "telegram" or agent != task["iss"]:
                continue
            agents = await self.bridge.client.agents()
            agent_row = next((a for a in agents if a["did"] == agent), None)
            actions = [] if self.bridge.mode == "readonly" else ["deny"]
            if self.bridge.mode == "full":
                actions += ["approve_one", "confirm_as_asked", "request_narrow"]
            if not actions:
                text = "AUTH REQUIRED\n" + format_lines(lines)
                if len(text) > 3800:
                    raise BridgeError("Card too long; review locally")
                result = await self.bot.send_message(chat_id=channel, text=text)
                if result:
                    await ref_call(
                        self.bridge,
                        "record_ref",
                        "telegram",
                        channel,
                        task_id,
                        str(result.message_id),
                    )
            for action in actions:
                try:
                    (
                        token,
                        reviewed,
                        grant,
                        agent_row,
                        approval,
                    ) = await self.bridge.issue(
                        platform, channel, user_id, task_id, action
                    )
                except BridgeError:
                    continue
                text = "AUTH REQUIRED\n" + format_lines(
                    render(reviewed, agent_row, grant)
                )
                if action != "deny" and not grant:
                    text += f"\nCredential on approval: {json.dumps(approval.get('credential_handle'), ensure_ascii=True)}"
                text += f"\nAuthorized platform user: {json.dumps(user_id, ensure_ascii=True)}"
                if len(text) > 3800:
                    raise BridgeError("Card too long; review locally")
                label = {
                    "deny": "Deny",
                    "approve_one": "Approve 1 call",
                    "confirm_as_asked": "Review approval as asked",
                    "request_narrow": "Narrow limits",
                }[action]
                if action == "confirm_as_asked":
                    token = "confirm:" + token
                if action == "request_narrow":
                    token = "narrow:" + token
                markup = InlineKeyboardMarkup(
                    [[InlineKeyboardButton(label, callback_data=token)]]
                )
                result = await self.bot.send_message(
                    chat_id=channel, text=text, reply_markup=markup
                )
                if result:
                    await ref_call(
                        self.bridge,
                        "record_ref",
                        "telegram",
                        channel,
                        task_id,
                        str(result.message_id),
                    )

    async def tracked(self) -> set[str]:
        return {r[1] for r in await ref_call(self.bridge, "references", "telegram")}

    async def closed(self, task_id: str, state: str, *, retain: bool = False) -> None:
        for channel, _, message in await ref_call(
            self.bridge, "references", "telegram", task_id
        ):
            await self.bot.edit_message_text(
                chat_id=channel,
                message_id=int(message),
                text="Signet grant revoked."
                if state == "GRANT_REVOKED"
                else "Signet task is no longer awaiting approval.",
            )
            if not retain:
                await ref_call(
                    self.bridge, "remove_ref", "telegram", channel, task_id, message
                )


async def handle_callback(bridge: Bridge, update: Any) -> None:
    query = update.callback_query
    await query.answer("Processing; check the owner companion for the outcome")
    try:
        channel, user = str(query.message.chat.id), str(query.from_user.id)
        if query.data.startswith("private:"):
            _, original_channel, token = query.data.split(":", 2)
            if (
                getattr(query.message.chat, "type", None) != "private"
                or channel != user
            ):
                raise BridgeError(
                    "Confirmation must arrive in the owner's private chat"
                )
            await bridge.decide(token, "telegram", original_channel, user)
            await query.edit_message_reply_markup(reply_markup=None)
            return
        if query.data.startswith("narrow:"):
            token = query.data.removeprefix("narrow:")
            await query.get_bot().send_message(
                chat_id=user,
                text=(
                    "Reply in this private chat with /signet_narrow "
                    + channel
                    + " "
                    + token
                    + " CALLS BUDGET SECONDS (use - for any limit to keep as requested)."
                ),
            )
            return
        if query.data.startswith("confirm:"):
            from telegram import InlineKeyboardButton, InlineKeyboardMarkup

            token, task, grant, agent, approval = await bridge.confirm(
                query.data.removeprefix("confirm:"), "telegram", channel, user
            )
            text = "Confirm approval as asked after reviewing again:\n" + format_lines(
                render(task, agent, grant)
            )
            if approval.get("credential_handle"):
                text += "\nCredential on approval: " + json.dumps(
                    approval["credential_handle"], ensure_ascii=True
                )
            if len(text) > 3800:
                raise BridgeError("Card too long")
            callback = f"private:{channel}:{token}"
            if len(callback.encode()) > 64:
                raise BridgeError("Confirmation identifier too long")
            await query.get_bot().send_message(
                chat_id=user,
                text=text,
                reply_markup=InlineKeyboardMarkup(
                    [
                        [
                            InlineKeyboardButton(
                                "Confirm approval as asked", callback_data=callback
                            )
                        ]
                    ]
                ),
            )
            return
        await bridge.decide(query.data, "telegram", channel, user)
    except (BridgeError, AttributeError, TypeError, ValueError):
        return
    else:
        await query.edit_message_reply_markup(reply_markup=None)


async def handle_narrow(bridge: Bridge, update: Any) -> None:
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup

    message = update.effective_message
    try:
        user = str(update.effective_user.id)
        if message.chat.type != "private" or str(message.chat.id) != user:
            return
        parts = message.text.split()
        if len(parts) != 6 or parts[0] != "/signet_narrow":
            return
        _, channel, first, calls, budget, duration = parts
        limits = parse_limits(
            {
                "limit_calls": "" if calls == "-" else calls,
                "budget_max": "" if budget == "-" else budget,
                "expires_in": "" if duration == "-" else duration,
            }
        )
        token, task, grant, agent, approval = await bridge.confirm(
            first, "telegram", channel, user, limits
        )
        text = "Confirm narrowed approval after reviewing again:\n" + format_lines(
            render(task, agent, grant)
        )
        text += "\nApproved limits: " + json.dumps(
            approval, sort_keys=True, ensure_ascii=True
        )
        callback = f"private:{channel}:{token}"
        if len(text) > 3800 or len(callback.encode()) > 64:
            raise BridgeError("Card too long")
        await message.reply_text(
            text,
            reply_markup=InlineKeyboardMarkup(
                [
                    [
                        InlineKeyboardButton(
                            "Confirm narrowed approval", callback_data=callback
                        )
                    ]
                ]
            ),
        )
    except (BridgeError, AttributeError, TypeError, ValueError):
        return


async def run_telegram(bridge: Bridge, bot_token: str) -> None:
    from telegram.ext import Application, CallbackQueryHandler, MessageHandler, filters

    app = Application.builder().token(bot_token).build()

    async def callback(update, context):
        await handle_callback(bridge, update)

    app.add_handler(CallbackQueryHandler(callback))

    async def narrow(update, context):
        await handle_narrow(bridge, update)

    app.add_handler(MessageHandler(filters.Regex(r"^/signet_narrow(?:\s|$)"), narrow))
    await app.initialize()
    try:
        await app.updater.start_polling(allowed_updates=["callback_query", "message"])
        await app.start()
        try:
            await ApprovalFeed(bridge.client, TelegramSink(bridge, app.bot)).run()
        finally:
            await app.updater.stop()
            await app.stop()
    finally:
        await app.shutdown()
