import asyncio
import time
from signet_bridge.core import Bridge
from signet_bridge.slack import SlackSink, install_actions


class Wallet:
    def __init__(self):
        self.task = {
            "id": "task",
            "iss": "did:webvh:abc:agent.example",
            "state": "TASK_STATE_AUTH_REQUIRED",
            "action": "invoke",
            "payload": {"args": {"secret": "hidden"}},
            "op": "read",
            "approval_summary": {"resource": "report"},
            "expires_at": int(time.time()) + 100,
            "expires_utc": "soon",
        }
        self.calls = []

    async def tasks(self, **kwargs):
        return [self.task.copy()]

    async def grants(self):
        return []

    async def accounts(self):
        return [{"handle": "account", "operations": ["read"]}]

    async def agents(self):
        return [{"did": self.task["iss"], "connected": True}]

    async def approve(self, task, approval):
        self.calls.append((task, approval))

    async def deny(self, task):
        self.calls.append((task, "deny"))


def test_slack_callback_checks_user_and_does_not_send_payload(tmp_path):
    class Api:
        def __init__(self):
            self.messages = []

        async def chat_postMessage(self, **message):
            self.messages.append(message)

    class App:
        def view(self, name):
            def register(fn):
                self.view_handler = fn
                return fn

            return register

        def action(self, name):
            def register(fn):
                self.handler = fn
                return fn

            return register

    async def run():
        wallet, api, app = Wallet(), Api(), App()
        bridge = Bridge(wallet, tmp_path / "state", "full")
        bridge.bind("slack", "channel", "owner", wallet.task["iss"], "account")
        await SlackSink(bridge, api).pending("task", [])
        assert len(api.messages) == 4
        assert "hidden" not in repr(api.messages)
        button = api.messages[1]["blocks"][1]["elements"][0]
        install_actions(app, bridge)
        responses = []

        async def ack():
            pass

        async def respond(**kwargs):
            responses.append(kwargs)

        body = {
            "actions": [button],
            "channel": {"id": "channel"},
            "user": {"id": "stranger"},
        }
        await app.handler(ack, body, respond)
        assert not wallet.calls
        body["user"]["id"] = "owner"
        await app.handler(ack, body, respond)
        assert wallet.calls == [
            ("task", {"credential_handle": "account", "limit_calls": 1})
        ]
        assert all(r["response_type"] == "ephemeral" for r in responses)
        bridge.close()

    asyncio.run(run())


def test_recorded_cards_close_after_restart(tmp_path):
    class Api:
        def __init__(self):
            self.counter = 0
            self.updated = []

        async def chat_postMessage(self, **message):
            self.counter += 1
            return {"ts": str(self.counter)}

        async def chat_update(self, **message):
            self.updated.append(message)

    async def run():
        wallet, api = Wallet(), Api()
        path = tmp_path / "state"
        bridge = Bridge(wallet, path, "full")
        bridge.bind("slack", "channel", "owner", wallet.task["iss"], "account")
        sink = SlackSink(bridge, api)
        await sink.pending("task", [])
        assert await sink.tracked() == {"task"}
        bridge.close()
        bridge = Bridge(wallet, path, "full")
        sink = SlackSink(bridge, api)
        await sink.closed("task", "TASK_STATE_COMPLETED")
        assert len(api.updated) == 4
        assert not await sink.tracked()
        bridge.close()

    asyncio.run(run())


def test_feed_restart_does_not_repost_unchanged_cards(tmp_path):
    from signet_bridge.feed import ApprovalFeed

    class Api:
        def __init__(self):
            self.counter = 0

        async def chat_postMessage(self, **message):
            self.counter += 1
            return {"ts": str(self.counter)}

    class LiveWallet(Wallet):
        async def events(self):
            yield {
                "kind": "reconcile",
                "tasks": [self.task.copy()],
                "recent_events": [],
            }

    async def run():
        wallet, api, path = LiveWallet(), Api(), tmp_path / "state"
        bridge = Bridge(wallet, path, "full")
        bridge.bind("slack", "channel", "owner", wallet.task["iss"], "account")
        await ApprovalFeed(wallet, SlackSink(bridge, api)).run()
        assert api.counter == 4
        bridge.close()
        bridge = Bridge(wallet, path, "full")
        await ApprovalFeed(wallet, SlackSink(bridge, api)).run()
        assert api.counter == 4
        bridge.close()

    asyncio.run(run())


def test_slack_as_asked_requires_second_authenticated_tap(tmp_path):
    class Api:
        def __init__(self):
            self.messages = []

        async def chat_postMessage(self, **message):
            self.messages.append(message)

    class App:
        def view(self, name):
            def register(fn):
                self.view_handler = fn
                return fn

            return register

        def action(self, name):
            def register(fn):
                self.handler = fn
                return fn

            return register

    async def run():
        wallet, api, app = Wallet(), Api(), App()
        bridge = Bridge(wallet, tmp_path / "state", "full")
        bridge.bind("slack", "channel", "owner", wallet.task["iss"], "account")
        await SlackSink(bridge, api).pending("task", [])
        button = api.messages[2]["blocks"][1]["elements"][0]
        install_actions(app, bridge)
        responses = []

        async def ack():
            pass

        async def respond(**kw):
            responses.append(kw)

        body = {
            "actions": [button],
            "channel": {"id": "channel"},
            "user": {"id": "owner"},
        }
        await app.handler(ack, body, respond)
        assert not wallet.calls and responses[0]["response_type"] == "ephemeral"
        second = responses[0]["blocks"][1]["elements"][0]
        body["actions"] = [second]
        body["user"]["id"] = "stranger"
        await app.handler(ack, body, respond)
        assert not wallet.calls
        body["user"]["id"] = "owner"
        await app.handler(ack, body, respond)
        assert wallet.calls == [("task", {"credential_handle": "account"})]
        bridge.close()

    asyncio.run(run())


def test_slack_narrow_modal_issues_confirmed_exact_limits(tmp_path):
    class App:
        def action(self, name):
            def register(fn):
                self.handler = fn
                return fn

            return register

        def view(self, name):
            def register(fn):
                self.view_handler = fn
                return fn

            return register

    class Client:
        def __init__(self):
            self.messages = []

        async def chat_postEphemeral(self, **kwargs):
            self.messages.append(kwargs)

    async def run():
        wallet, app, client = Wallet(), App(), Client()
        wallet.task["jit_grant"] = {
            "requested_limit": 5,
            "requested_budget_max": 100,
            "requested_ttl_secs": 600,
        }
        bridge = Bridge(wallet, tmp_path / "state", "full")
        bridge.bind("slack", "channel", "owner", wallet.task["iss"], "account")
        token, _, _, _, _ = await bridge.issue(
            "slack", "channel", "owner", "task", "request_narrow"
        )
        install_actions(app, bridge)
        import json

        values = {
            k: {"value": {"value": v}}
            for k, v in (
                ("limit_calls", "2"),
                ("budget_max", "50"),
                ("expires_in", "300"),
            )
        }
        body = {
            "user": {"id": "owner"},
            "view": {
                "private_metadata": json.dumps({"token": token, "channel": "channel"}),
                "state": {"values": values},
            },
        }

        async def ack():
            pass

        await app.view_handler(ack, body, client)
        button = client.messages[0]["blocks"][1]["elements"][0]
        await bridge.decide(button["value"], "slack", "channel", "owner")
        assert wallet.calls == [
            (
                "task",
                {
                    "credential_handle": "account",
                    "limit_calls": 2,
                    "budget_max": 50,
                    "expires_in": 300,
                },
            )
        ]
        bridge.close()

    asyncio.run(run())


def test_completed_card_survives_restart_and_shows_revocation(tmp_path):
    from signet_bridge.feed import ApprovalFeed

    class Api:
        def __init__(self):
            self.counter = 0
            self.updated = []

        async def chat_postMessage(self, **message):
            self.counter += 1
            return {"ts": str(self.counter)}

        async def chat_update(self, **message):
            self.updated.append(message)

    class Lifecycle(Wallet):
        def __init__(self):
            super().__init__()
            self.revoked = False

        async def grants(self):
            return [
                {
                    "id": "grant-1",
                    "revoked": self.revoked,
                    "credential_handle": "account",
                    "target": {},
                    "used_calls": 1,
                    "limit_calls": 2,
                    "budget_spent": 0,
                    "budget_max": None,
                    "expires_utc": "soon",
                    "version": 1,
                }
            ]

        async def events(self):
            yield {
                "kind": "reconcile",
                "tasks": [self.task.copy()],
                "recent_events": [],
            }
            self.revoked = True
            yield {
                "kind": "reconcile",
                "tasks": [self.task.copy()],
                "recent_events": [],
            }

    async def run():
        wallet, api = Lifecycle(), Api()
        path = tmp_path / "state"
        bridge = Bridge(wallet, path, "readonly")
        bridge.bind("slack", "channel", "owner", wallet.task["iss"], "account")
        feed = ApprovalFeed(wallet, SlackSink(bridge, api))
        await feed.reconcile([wallet.task.copy()])
        wallet.task.update(state="TASK_STATE_COMPLETED", grant_id="grant-1")
        await feed.reconcile([wallet.task.copy()])
        assert await SlackSink(bridge, api).tracked() == {"task"}
        bridge.close()
        bridge = Bridge(wallet, path, "readonly")
        await ApprovalFeed(wallet, SlackSink(bridge, api)).run()
        assert any(
            message["text"] == "Signet grant revoked." for message in api.updated
        )
        assert not await SlackSink(bridge, api).tracked()
        bridge.close()

    asyncio.run(run())


def test_card_and_logs_do_not_contain_owner_token(tmp_path, caplog):
    marker = "OWNER_TOKEN_CAPTURE_MARKER_92831"

    class Api:
        def __init__(self):
            self.messages = []

        async def chat_postMessage(self, **kwargs):
            self.messages.append(kwargs)
            return {"ts": str(len(self.messages))}

    async def run():
        wallet = Wallet()
        wallet.owner_token = marker
        wallet.task["payload"]["args"]["secret"] = marker
        api = Api()
        bridge = Bridge(wallet, tmp_path / "state", "readonly")
        bridge.bind("slack", "channel", "owner", wallet.task["iss"], "account")
        await SlackSink(bridge, api).pending("task", [])
        assert marker not in repr(api.messages)
        assert marker not in caplog.text
        bridge.close()

    asyncio.run(run())
