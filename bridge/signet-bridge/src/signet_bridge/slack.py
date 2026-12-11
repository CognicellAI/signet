"""Experimental Slack Socket Mode adapter; requires an explicitly bound user."""

import asyncio
import json
from typing import Any

from .core import Bridge, BridgeError
from .feed import ApprovalFeed, format_lines, parse_limits, ref_call, render


class SlackSink:
    platform = "slack"

    def __init__(self, bridge: Bridge, api: Any):
        self.bridge, self.api = bridge, api

    async def pending(self, task_id: str, lines: list[tuple[str, str]]) -> None:
        tasks = await self.bridge.client.tasks(state="TASK_STATE_AUTH_REQUIRED")
        task = next((t for t in tasks if t["id"] == task_id), None)
        if task is None:
            return
        for platform, channel, user_id, agent, handle in self.bridge.bindings():
            if platform != "slack" or agent != task["iss"]:
                continue
            agents = await self.bridge.client.agents()
            agent_row = next((a for a in agents if a["did"] == agent), None)
            actions = [] if self.bridge.mode == "readonly" else ["deny"]
            if self.bridge.mode == "full":
                actions += ["approve_one", "confirm_as_asked", "request_narrow"]
            if not actions:
                text = "AUTH REQUIRED\n" + format_lines(lines)
                if len(text) > 2800:
                    raise BridgeError("Card exceeds Slack limit; review locally")
                result = await self.api.chat_postMessage(
                    channel=channel, text=text, mrkdwn=False
                )
                if result and result.get("ts"):
                    await ref_call(
                        self.bridge,
                        "record_ref",
                        "slack",
                        channel,
                        task_id,
                        result["ts"],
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
                details = render(reviewed, agent_row, grant)
                text = "AUTH REQUIRED\n" + format_lines(details)
                if action != "deny" and not grant:
                    text += f"\nCredential on approval: {json.dumps(approval.get('credential_handle'), ensure_ascii=True)}"
                text += f"\nAuthorized platform user: {json.dumps(user_id, ensure_ascii=True)}"
                if len(text) > 2800:
                    raise BridgeError("Card exceeds Slack limit; review locally")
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
                result = await self.api.chat_postMessage(
                    channel=channel,
                    text="Signet owner decision",
                    blocks=[
                        {
                            "type": "section",
                            "text": {"type": "plain_text", "text": text},
                        },
                        {
                            "type": "actions",
                            "elements": [
                                {
                                    "type": "button",
                                    "action_id": "signet_decision",
                                    "text": {"type": "plain_text", "text": label},
                                    "value": token,
                                }
                            ],
                        },
                    ],
                )
                if result and result.get("ts"):
                    await ref_call(
                        self.bridge,
                        "record_ref",
                        "slack",
                        channel,
                        task_id,
                        result["ts"],
                    )

    async def tracked(self) -> set[str]:
        return {r[1] for r in await ref_call(self.bridge, "references", "slack")}

    async def closed(self, task_id: str, state: str, *, retain: bool = False) -> None:
        for channel, _, message in await ref_call(
            self.bridge, "references", "slack", task_id
        ):
            await self.api.chat_update(
                channel=channel,
                ts=message,
                text="Signet grant revoked."
                if state == "GRANT_REVOKED"
                else "Signet task is no longer awaiting approval.",
                blocks=[],
            )
            if not retain:
                await ref_call(
                    self.bridge, "remove_ref", "slack", channel, task_id, message
                )


def install_actions(app: Any, bridge: Bridge) -> None:
    @app.action("signet_decision")
    async def handle(ack, body, respond, client=None):
        await ack()
        try:
            token = body["actions"][0]["value"]
            channel, user = body["channel"]["id"], body["user"]["id"]
            if token.startswith("narrow:"):
                blocks = []
                for key, label in (
                    ("limit_calls", "Call limit"),
                    ("budget_max", "Budget maximum"),
                    ("expires_in", "Duration in seconds"),
                ):
                    blocks.append(
                        {
                            "type": "input",
                            "block_id": key,
                            "optional": True,
                            "label": {"type": "plain_text", "text": label},
                            "element": {
                                "type": "plain_text_input",
                                "action_id": "value",
                            },
                        }
                    )
                await client.views_open(
                    trigger_id=body["trigger_id"],
                    view={
                        "type": "modal",
                        "callback_id": "signet_narrow",
                        "private_metadata": json.dumps(
                            {"token": token.removeprefix("narrow:"), "channel": channel}
                        ),
                        "title": {"type": "plain_text", "text": "Narrow Signet limits"},
                        "submit": {"type": "plain_text", "text": "Review"},
                        "blocks": blocks,
                    },
                )
                return
            if token.startswith("confirm:"):
                next_token, task, grant, agent, approval = await bridge.confirm(
                    token.removeprefix("confirm:"), "slack", channel, user
                )
                text = (
                    "Confirm approval as asked after reviewing again:\n"
                    + format_lines(render(task, agent, grant))
                )
                if approval.get("credential_handle"):
                    text += "\nCredential on approval: " + json.dumps(
                        approval["credential_handle"], ensure_ascii=True
                    )
                if len(text) > 2800:
                    raise BridgeError("Card too long")
                await respond(
                    response_type="ephemeral",
                    replace_original=False,
                    text="Confirm Signet decision",
                    blocks=[
                        {
                            "type": "section",
                            "text": {"type": "plain_text", "text": text},
                        },
                        {
                            "type": "actions",
                            "elements": [
                                {
                                    "type": "button",
                                    "action_id": "signet_decision",
                                    "text": {
                                        "type": "plain_text",
                                        "text": "Confirm approval as asked",
                                    },
                                    "value": next_token,
                                }
                            ],
                        },
                    ],
                )
                return
            await bridge.decide(token, "slack", channel, user)
        except (BridgeError, KeyError, IndexError, TypeError):
            await respond(
                text="Decision unavailable. Review the task in your owner companion.",
                response_type="ephemeral",
            )
        else:
            await respond(
                text="Decision submitted. Check the owner companion for the outcome.",
                response_type="ephemeral",
            )

    @app.view("signet_narrow")
    async def narrow(ack, body, client):
        await ack()
        try:
            metadata = json.loads(body["view"]["private_metadata"])
            values = body["view"]["state"]["values"]
            limits = parse_limits(
                {
                    key: (values[key]["value"].get("value") or "")
                    for key in ("limit_calls", "budget_max", "expires_in")
                }
            )
            user, channel = body["user"]["id"], metadata["channel"]
            token, task, grant, agent, approval = await bridge.confirm(
                metadata["token"], "slack", channel, user, limits
            )
            text = "Confirm narrowed approval after reviewing again:\n" + format_lines(
                render(task, agent, grant)
            )
            text += "\nApproved limits: " + json.dumps(
                approval, sort_keys=True, ensure_ascii=True
            )
            if len(text) > 2800:
                raise BridgeError("Card too long")
            await client.chat_postEphemeral(
                channel=channel,
                user=user,
                text="Confirm Signet decision",
                blocks=[
                    {"type": "section", "text": {"type": "plain_text", "text": text}},
                    {
                        "type": "actions",
                        "elements": [
                            {
                                "type": "button",
                                "action_id": "signet_decision",
                                "text": {
                                    "type": "plain_text",
                                    "text": "Confirm narrowed approval",
                                },
                                "value": token,
                            }
                        ],
                    },
                ],
            )
        except (BridgeError, KeyError, ValueError, TypeError):
            return


async def run_slack(bridge: Bridge, bot_token: str, app_token: str) -> None:
    from slack_bolt.async_app import AsyncApp
    from slack_bolt.adapter.socket_mode.async_handler import AsyncSocketModeHandler

    app = AsyncApp(token=bot_token)
    install_actions(app, bridge)
    handler = AsyncSocketModeHandler(app, app_token)
    try:
        async with asyncio.TaskGroup() as group:
            group.create_task(handler.start_async())
            group.create_task(
                ApprovalFeed(bridge.client, SlackSink(bridge, app.client)).run()
            )
    finally:
        await handler.close_async()
