"""Experimental Discord gateway adapter."""

import asyncio
import json
from typing import Any
from .core import Bridge, BridgeError
from .feed import ApprovalFeed, format_lines, parse_limits, ref_call, render


class DiscordSink:
    platform = "discord"

    def __init__(self, bridge: Bridge, client: Any):
        self.bridge, self.client = bridge, client

    async def pending(self, task_id: str, lines: list[tuple[str, str]]) -> None:
        import discord

        tasks = await self.bridge.client.tasks(state="TASK_STATE_AUTH_REQUIRED")
        task = next((t for t in tasks if t["id"] == task_id), None)
        if task is None:
            return
        for platform, channel, user_id, agent, handle in self.bridge.bindings():
            if platform != "discord" or agent != task["iss"]:
                continue
            destination = self.client.get_channel(
                int(channel)
            ) or await self.client.fetch_channel(int(channel))
            agents = await self.bridge.client.agents()
            agent_row = next((a for a in agents if a["did"] == agent), None)
            actions = [] if self.bridge.mode == "readonly" else ["deny"]
            if self.bridge.mode == "full":
                actions += ["approve_one", "confirm_as_asked", "request_narrow"]
            if not actions:
                text = "AUTH REQUIRED\n" + format_lines(lines)
                if len(text) > 1900:
                    raise BridgeError("Card too long; review locally")
                result = await destination.send(
                    discord.utils.escape_markdown(text),
                    allowed_mentions=discord.AllowedMentions.none(),
                )
                if result:
                    await ref_call(
                        self.bridge,
                        "record_ref",
                        "discord",
                        channel,
                        task_id,
                        str(result.id),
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
                if len(text) > 1900:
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
                view = discord.ui.View(timeout=None)
                view.add_item(
                    discord.ui.Button(label=label, custom_id="signet:" + token)
                )
                result = await destination.send(
                    discord.utils.escape_markdown(text),
                    view=view,
                    allowed_mentions=discord.AllowedMentions.none(),
                )
                if result:
                    await ref_call(
                        self.bridge,
                        "record_ref",
                        "discord",
                        channel,
                        task_id,
                        str(result.id),
                    )

    async def tracked(self) -> set[str]:
        return {r[1] for r in await ref_call(self.bridge, "references", "discord")}

    async def closed(self, task_id: str, state: str, *, retain: bool = False) -> None:
        for channel, _, message_id in await ref_call(
            self.bridge, "references", "discord", task_id
        ):
            channel_obj = self.client.get_channel(
                int(channel)
            ) or await self.client.fetch_channel(int(channel))
            message = await channel_obj.fetch_message(int(message_id))
            await message.edit(
                content="Signet grant revoked."
                if state == "GRANT_REVOKED"
                else "Signet task is no longer awaiting approval.",
                view=None,
            )
            if not retain:
                await ref_call(
                    self.bridge, "remove_ref", "discord", channel, task_id, message_id
                )


async def handle_interaction(bridge: Bridge, interaction: Any) -> None:
    custom_id = (interaction.data or {}).get("custom_id", "")
    if not custom_id.startswith("signet:"):
        return
    token = custom_id.removeprefix("signet:")
    if token.startswith("narrow:"):
        import discord

        first = token.removeprefix("narrow:")
        channel, user = str(interaction.channel_id), str(interaction.user.id)

        class NarrowModal(discord.ui.Modal, title="Narrow Signet limits"):
            calls = discord.ui.TextInput(label="Call limit", required=False)
            budget = discord.ui.TextInput(label="Budget maximum", required=False)
            duration = discord.ui.TextInput(label="Duration in seconds", required=False)

            async def on_submit(self, submitted):
                await submitted.response.defer(ephemeral=True)
                try:
                    if (
                        str(submitted.user.id) != user
                        or str(submitted.channel_id) != channel
                    ):
                        raise BridgeError("Invalid user or channel")
                    limits = parse_limits(
                        {
                            "limit_calls": str(self.calls),
                            "budget_max": str(self.budget),
                            "expires_in": str(self.duration),
                        }
                    )
                    next_token, task, grant, agent, approval = await bridge.confirm(
                        first, "discord", channel, user, limits
                    )
                    text = (
                        "Confirm narrowed approval after reviewing again:\n"
                        + format_lines(render(task, agent, grant))
                    )
                    text += "\nApproved limits: " + json.dumps(
                        approval, sort_keys=True, ensure_ascii=True
                    )
                    if len(text) > 1900:
                        raise BridgeError("Card too long")
                    view = discord.ui.View(timeout=300)
                    view.add_item(
                        discord.ui.Button(
                            label="Confirm narrowed approval",
                            custom_id="signet:" + next_token,
                        )
                    )
                    await submitted.followup.send(
                        discord.utils.escape_markdown(text),
                        view=view,
                        ephemeral=True,
                        allowed_mentions=discord.AllowedMentions.none(),
                    )
                except (BridgeError, ValueError):
                    await submitted.followup.send(
                        "Decision unavailable. Review locally.", ephemeral=True
                    )

        await interaction.response.send_modal(NarrowModal())
        return
    await interaction.response.defer(ephemeral=True)
    try:
        channel, user = str(interaction.channel_id), str(interaction.user.id)
        if token.startswith("confirm:"):
            import discord

            next_token, task, grant, agent, approval = await bridge.confirm(
                token.removeprefix("confirm:"), "discord", channel, user
            )
            text = "Confirm approval as asked after reviewing again:\n" + format_lines(
                render(task, agent, grant)
            )
            if approval.get("credential_handle"):
                text += "\nCredential on approval: " + json.dumps(
                    approval["credential_handle"], ensure_ascii=True
                )
            if len(text) > 1900:
                raise BridgeError("Card too long")
            view = discord.ui.View(timeout=300)
            view.add_item(
                discord.ui.Button(
                    label="Confirm approval as asked", custom_id="signet:" + next_token
                )
            )
            await interaction.followup.send(
                discord.utils.escape_markdown(text),
                view=view,
                ephemeral=True,
                allowed_mentions=discord.AllowedMentions.none(),
            )
            return
        await bridge.decide(token, "discord", channel, user)
    except (BridgeError, AttributeError, TypeError):
        text = "Decision unavailable. Review it in the owner companion."
    else:
        text = "Decision submitted. Check the owner companion for the outcome."
    await interaction.followup.send(text, ephemeral=True)


async def run_discord(bridge: Bridge, bot_token: str) -> None:
    import discord

    client = discord.Client(intents=discord.Intents.none())
    feed_task = None

    @client.event
    async def on_ready():
        nonlocal feed_task
        if feed_task is None:
            feed_task = asyncio.create_task(
                ApprovalFeed(bridge.client, DiscordSink(bridge, client)).run()
            )
            feed_task.add_done_callback(
                lambda task: asyncio.create_task(client.close())
            )

    @client.event
    async def on_interaction(interaction):
        await handle_interaction(bridge, interaction)

    try:
        await client.start(bot_token)
        if feed_task and feed_task.done():
            feed_task.result()
    finally:
        if feed_task and not feed_task.done():
            feed_task.cancel()
            await asyncio.gather(feed_task, return_exceptions=True)
        await client.close()
