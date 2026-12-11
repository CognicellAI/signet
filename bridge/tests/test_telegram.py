import asyncio
from types import SimpleNamespace
from test_slack import Wallet
from signet_bridge.core import Bridge
from signet_bridge.telegram import TelegramSink, handle_callback


def test_telegram_card_callback_restricts_user(tmp_path):
    class Bot:
        def __init__(self): self.messages = []
        async def send_message(self, **kwargs): self.messages.append(kwargs)
    class Query:
        def __init__(self, token, user):
            self.data = token
            self.from_user = SimpleNamespace(id=user)
            self.message = SimpleNamespace(chat=SimpleNamespace(id=123))
            self.edited = False
        async def answer(self, *args, **kwargs): pass
        async def edit_message_reply_markup(self, **kwargs): self.edited = True
    async def run():
        wallet, bot = Wallet(), Bot()
        bridge = Bridge(wallet, tmp_path / "state", "full")
        bridge.bind("telegram", "123", "456", wallet.task["iss"], "account")
        await TelegramSink(bridge, bot).pending("task", [])
        assert len(bot.messages) == 4
        assert "hidden" not in repr(bot.messages)
        token = bot.messages[1]["reply_markup"].inline_keyboard[0][0].callback_data
        bad = Query(token, 789)
        await handle_callback(bridge, SimpleNamespace(callback_query=bad))
        assert not wallet.calls and not bad.edited
        good = Query(token, 456)
        await handle_callback(bridge, SimpleNamespace(callback_query=good))
        assert len(wallet.calls) == 1 and good.edited
        bridge.close()
    asyncio.run(run())


def test_as_asked_second_confirmation_is_private_and_user_bound(tmp_path):
    class Bot:
        def __init__(self): self.messages = []
        async def send_message(self, **kwargs): self.messages.append(kwargs)
    class Query:
        def __init__(self, data, user, chat, kind, bot):
            self.data, self.from_user = data, SimpleNamespace(id=user)
            self.message = SimpleNamespace(chat=SimpleNamespace(id=chat, type=kind))
            self.bot = bot
        def get_bot(self): return self.bot
        async def answer(self, *args, **kwargs): pass
        async def edit_message_reply_markup(self, **kwargs): pass
    async def run():
        wallet, bot = Wallet(), Bot()
        bridge = Bridge(wallet, tmp_path / "state", "full")
        bridge.bind("telegram", "123", "456", wallet.task["iss"], "account")
        first, _, _, _, _ = await bridge.issue("telegram", "123", "456", "task", "confirm_as_asked")
        await handle_callback(bridge, SimpleNamespace(callback_query=Query("confirm:" + first, 456, 123, "group", bot)))
        assert not wallet.calls and bot.messages[0]["chat_id"] == "456"
        second = bot.messages[0]["reply_markup"].inline_keyboard[0][0].callback_data
        await handle_callback(bridge, SimpleNamespace(callback_query=Query(second, 789, 789, "private", bot)))
        assert not wallet.calls
        await handle_callback(bridge, SimpleNamespace(callback_query=Query(second, 456, 456, "private", bot)))
        assert len(wallet.calls) == 1
        bridge.close()
    asyncio.run(run())


def test_telegram_narrow_private_command_confirms_limits(tmp_path):
    from signet_bridge.telegram import handle_narrow
    class Message:
        def __init__(self, text):
            self.text, self.chat, self.responses = text, SimpleNamespace(type="private", id=456), []
        async def reply_text(self, text, **kwargs): self.responses.append(kwargs)
    async def run():
        wallet = Wallet()
        wallet.task["jit_grant"] = {"requested_limit": 5, "requested_budget_max": 100, "requested_ttl_secs": 600}
        bridge = Bridge(wallet, tmp_path / "state", "full")
        bridge.bind("telegram", "123", "456", wallet.task["iss"], "account")
        first, _, _, _, _ = await bridge.issue("telegram", "123", "456", "task", "request_narrow")
        message = Message(f"/signet_narrow 123 {first} 2 50 300")
        await handle_narrow(bridge, SimpleNamespace(effective_message=message, effective_user=SimpleNamespace(id=456)))
        token = message.responses[0]["reply_markup"].inline_keyboard[0][0].callback_data.split(":", 2)[2]
        await bridge.decide(token, "telegram", "123", "456")
        assert wallet.calls[0][1]["budget_max"] == 50
        bridge.close()
    asyncio.run(run())
