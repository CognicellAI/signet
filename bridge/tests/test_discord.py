import asyncio
from types import SimpleNamespace
from test_slack import Wallet
from signet_bridge.core import Bridge
from signet_bridge.discord import DiscordSink, handle_interaction


def test_discord_user_binding_and_card(tmp_path):
    class Destination:
        def __init__(self): self.messages = []
        async def send(self, text, **kwargs): self.messages.append((text, kwargs))
    class Client:
        def __init__(self): self.destination = Destination()
        def get_channel(self, channel): return self.destination
    class Response:
        async def defer(self, **kwargs): pass
    class Followup:
        async def send(self, *args, **kwargs): pass
    async def run():
        wallet, discord = Wallet(), Client()
        bridge = Bridge(wallet, tmp_path / "state", "full")
        bridge.bind("discord", "123", "456", wallet.task["iss"], "account")
        await DiscordSink(bridge, discord).pending("task", [])
        assert len(discord.destination.messages) == 4
        assert "hidden" not in repr(discord.destination.messages)
        button = discord.destination.messages[1][1]["view"].children[0]
        event = SimpleNamespace(data={"custom_id": button.custom_id}, channel_id=123,
                                user=SimpleNamespace(id=789), response=Response(), followup=Followup())
        await handle_interaction(bridge, event)
        assert not wallet.calls
        event.user.id = 456
        await handle_interaction(bridge, event)
        assert len(wallet.calls) == 1
        bridge.close()
    asyncio.run(run())


def test_discord_as_asked_second_tap_is_ephemeral(tmp_path):
    class Response:
        async def defer(self, **kwargs): assert kwargs["ephemeral"]
    class Followup:
        def __init__(self): self.messages = []
        async def send(self, *args, **kwargs): self.messages.append((args, kwargs))
    async def run():
        wallet = Wallet()
        bridge = Bridge(wallet, tmp_path / "state", "full")
        bridge.bind("discord", "123", "456", wallet.task["iss"], "account")
        token, _, _, _, _ = await bridge.issue("discord", "123", "456", "task", "confirm_as_asked")
        followup = Followup()
        event = SimpleNamespace(data={"custom_id": "signet:confirm:" + token}, channel_id=123,
            user=SimpleNamespace(id=456), response=Response(), followup=followup)
        await handle_interaction(bridge, event)
        assert not wallet.calls and followup.messages[0][1]["ephemeral"]
        second = followup.messages[0][1]["view"].children[0].custom_id
        event.data["custom_id"] = second
        await handle_interaction(bridge, event)
        assert len(wallet.calls) == 1
        bridge.close()
    asyncio.run(run())


def test_discord_narrow_modal_issues_confirmed_limits(tmp_path):
    class Response:
        def __init__(self): self.modal = None
        async def send_modal(self, modal): self.modal = modal
        async def defer(self, **kwargs): pass
    class Followup:
        def __init__(self): self.messages = []
        async def send(self, *args, **kwargs): self.messages.append(kwargs)
    async def run():
        wallet = Wallet()
        wallet.task["jit_grant"] = {"requested_limit": 5, "requested_budget_max": 100, "requested_ttl_secs": 600}
        bridge = Bridge(wallet, tmp_path / "state", "full")
        bridge.bind("discord", "123", "456", wallet.task["iss"], "account")
        first, _, _, _, _ = await bridge.issue("discord", "123", "456", "task", "request_narrow")
        response, followup = Response(), Followup()
        event = SimpleNamespace(data={"custom_id": "signet:narrow:" + first}, channel_id=123,
            user=SimpleNamespace(id=456), response=response, followup=followup)
        await handle_interaction(bridge, event)
        modal = response.modal
        modal.calls._value, modal.budget._value, modal.duration._value = "2", "50", "300"
        await modal.on_submit(event)
        token = followup.messages[0]["view"].children[0].custom_id.removeprefix("signet:")
        await bridge.decide(token, "discord", "123", "456")
        assert wallet.calls[0][1]["limit_calls"] == 2
        bridge.close()
    asyncio.run(run())
