import asyncio
import time

import pytest
from signet_bridge.core import Bridge, BridgeError


class Wallet:
    def __init__(self):
        self.task = {"id": "task", "iss": "did:webvh:abc:agent.example", "state": "TASK_STATE_AUTH_REQUIRED", "action": "invoke", "payload": {}, "op": "read", "approval_summary": {"operation": "read"}, "expires_at": int(time.time()) + 100, "expires_utc": "soon"}
        self.calls = []
    async def tasks(self, **kwargs): return [self.task.copy()]
    async def grants(self): return []
    async def accounts(self): return [{"handle": "account", "operations": ["read"]}]
    async def agents(self): return [{"did": self.task["iss"], "connected": True}]
    async def approve(self, task_id, approval): self.calls.append((task_id, approval))
    async def deny(self, task_id): self.calls.append((task_id, "deny"))


def test_binding_mode_dedup_and_narrow(tmp_path):
    async def run():
        wallet = Wallet()
        bridge = Bridge(wallet, tmp_path / "state", "full")
        bridge.bind("slack", "channel", "owner", wallet.task["iss"], "account")
        token, _, _, _, _ = await bridge.issue("slack", "channel", "owner", "task", "approve_one")
        with pytest.raises(BridgeError):
            await bridge.decide(token, "slack", "channel", "intruder")
        await bridge.decide(token, "slack", "channel", "owner")
        with pytest.raises(BridgeError):
            await bridge.decide(token, "slack", "channel", "owner")
        assert wallet.calls == [("task", {"credential_handle": "account", "limit_calls": 1})]
        bridge.close()
    asyncio.run(run())


def test_rejects_changed_task_and_revoked_binding(tmp_path):
    async def run():
        wallet = Wallet()
        bridge = Bridge(wallet, tmp_path / "state", "full")
        bridge.bind("slack", "channel", "owner", wallet.task["iss"], "account")
        token, _, _, _, _ = await bridge.issue("slack", "channel", "owner", "task", "approve_one")
        wallet.task["op"] = "write"
        with pytest.raises(BridgeError): await bridge.decide(token, "slack", "channel", "owner")
        wallet.task["op"] = "read"
        bridge.unbind("slack", "channel", "owner", wallet.task["iss"])
        with pytest.raises(BridgeError): await bridge.decide(token, "slack", "channel", "owner")
        assert not wallet.calls
        bridge.close()
    asyncio.run(run())


def test_readonly_deny_only_and_missing_summary(tmp_path):
    async def run():
        wallet = Wallet()
        bridge = Bridge(wallet, tmp_path / "state", "readonly")
        bridge.bind("slack", "channel", "owner", wallet.task["iss"], "account")
        with pytest.raises(BridgeError): await bridge.issue("slack", "channel", "owner", "task", "deny")
        bridge.mode = "deny-only"
        with pytest.raises(BridgeError): await bridge.issue("slack", "channel", "owner", "task", "approve_one")
        token, _, _, _, _ = await bridge.issue("slack", "channel", "owner", "task", "deny")
        await bridge.decide(token, "slack", "channel", "owner")
        assert wallet.calls == [("task", "deny")]
        bridge.close()
    asyncio.run(run())


def test_different_callback_cannot_repeat_or_reverse_decision(tmp_path):
    async def run():
        wallet = Wallet()
        bridge = Bridge(wallet, tmp_path / "state", "full")
        bridge.bind("slack", "channel", "owner", wallet.task["iss"], "account")
        approve, _, _, _, _ = await bridge.issue("slack", "channel", "owner", "task", "approve_one")
        deny, _, _, _, _ = await bridge.issue("slack", "channel", "owner", "task", "deny")
        await bridge.decide(approve, "slack", "channel", "owner")
        with pytest.raises(BridgeError): await bridge.decide(deny, "slack", "channel", "owner")
        assert len(wallet.calls) == 1
        bridge.close()
    asyncio.run(run())


def test_unknown_dispatch_outcome_is_not_retried(tmp_path):
    class FailedWallet(Wallet):
        async def approve(self, task_id, approval):
            self.calls.append((task_id, approval))
            raise TimeoutError()

    async def run():
        wallet = FailedWallet()
        bridge = Bridge(wallet, tmp_path / "state", "full")
        bridge.bind("slack", "channel", "owner", wallet.task["iss"], "account")
        token, _, _, _, _ = await bridge.issue("slack", "channel", "owner", "task", "approve_one")
        with pytest.raises(TimeoutError): await bridge.decide(token, "slack", "channel", "owner")
        bridge.close()
        bridge = Bridge(wallet, tmp_path / "state", "full")
        with pytest.raises(BridgeError): await bridge.decide(token, "slack", "channel", "owner")
        assert len(wallet.calls) == 1
        bridge.close()
    asyncio.run(run())


def test_mode_change_from_another_process_disables_existing_callback(tmp_path):
    async def run():
        wallet = Wallet()
        path = tmp_path / "state"
        core = Bridge(wallet, path)
        core.set_mode("full")
        core.bind("slack", "channel", "owner", wallet.task["iss"], "account")
        token, _, _, _, _ = await core.issue("slack", "channel", "owner", "task", "approve_one")
        admin = Bridge(wallet, path)
        admin.set_mode("readonly")
        admin.close()
        with pytest.raises(BridgeError): await core.decide(token, "slack", "channel", "owner")
        assert not wallet.calls
        core.close()
    asyncio.run(run())


def test_as_asked_requires_two_bound_fresh_callbacks(tmp_path):
    async def run():
        wallet = Wallet()
        bridge = Bridge(wallet, tmp_path / "state", "full")
        bridge.bind("slack", "channel", "owner", wallet.task["iss"], "account")
        with pytest.raises(BridgeError):
            await bridge.issue("slack", "channel", "owner", "task", "approve_as_asked")
        first, _, _, _, _ = await bridge.issue("slack", "channel", "owner", "task", "confirm_as_asked")
        with pytest.raises(BridgeError): await bridge.decide(first, "slack", "channel", "owner")
        with pytest.raises(BridgeError): await bridge.confirm(first, "slack", "channel", "stranger")
        second, _, _, _, _ = await bridge.confirm(first, "slack", "channel", "owner")
        assert second != first and not wallet.calls
        with pytest.raises(BridgeError): await bridge.confirm(first, "slack", "channel", "owner")
        wallet.task["op"] = "changed"
        with pytest.raises(BridgeError): await bridge.decide(second, "slack", "channel", "owner")
        wallet.task["op"] = "read"
        await bridge.decide(second, "slack", "channel", "owner")
        assert wallet.calls == [("task", {"credential_handle": "account"})]
        bridge.close()
    asyncio.run(run())


def test_confirmation_rejects_revision_changed_between_reads(tmp_path):
    class Racing(Wallet):
        calls_to_tasks = 0
        mutate_on = 999
        async def tasks(self, **kwargs):
            self.calls_to_tasks += 1
            if self.calls_to_tasks == self.mutate_on:
                self.task["approval_summary"] = {"operation": "different"}
            return [self.task.copy()]
    async def run():
        wallet = Racing()
        bridge = Bridge(wallet, tmp_path / "state", "full")
        bridge.bind("slack", "channel", "owner", wallet.task["iss"], "account")
        first, _, _, _, _ = await bridge.issue("slack", "channel", "owner", "task", "confirm_as_asked")
        wallet.mutate_on = wallet.calls_to_tasks + 2
        with pytest.raises(BridgeError): await bridge.confirm(first, "slack", "channel", "owner")
        assert not wallet.calls
        bridge.close()
    asyncio.run(run())


def test_issue_rejects_credential_rebinding_during_async_read(tmp_path):
    class Racing(Wallet):
        bridge = None
        async def accounts(self):
            self.bridge.bind("slack", "channel", "owner", self.task["iss"], "other")
            return [{"handle": "account", "operations": ["read"]}]
    async def run():
        wallet = Racing()
        bridge = Bridge(wallet, tmp_path / "state", "full")
        wallet.bridge = bridge
        bridge.bind("slack", "channel", "owner", wallet.task["iss"], "account")
        with pytest.raises(BridgeError): await bridge.issue("slack", "channel", "owner", "task", "approve_one")
        assert not wallet.calls
        bridge.close()
    asyncio.run(run())


def test_narrow_rejects_wider_bounds_and_issues_exact_override(tmp_path):
    async def run():
        wallet = Wallet()
        wallet.task["jit_grant"] = {"requested_limit": 5, "requested_budget_max": 100, "requested_ttl_secs": 600}
        bridge = Bridge(wallet, tmp_path / "state", "full")
        bridge.bind("slack", "channel", "owner", wallet.task["iss"], "account")
        first, _, _, _, _ = await bridge.issue("slack", "channel", "owner", "task", "request_narrow")
        with pytest.raises(BridgeError): await bridge.confirm(first, "slack", "channel", "owner", {"limit_calls": 6})
        first, _, _, _, _ = await bridge.issue("slack", "channel", "owner", "task", "request_narrow")
        second, _, _, _, approval = await bridge.confirm(first, "slack", "channel", "owner", {"limit_calls": 2, "budget_max": 50, "expires_in": 300})
        assert approval == {"credential_handle": "account", "limit_calls": 2, "budget_max": 50, "expires_in": 300}
        await bridge.decide(second, "slack", "channel", "owner")
        assert wallet.calls == [("task", approval)]
        bridge.close()
    asyncio.run(run())


def test_budget_narrowing_requires_an_existing_requested_budget(tmp_path):
    async def run():
        wallet = Wallet()
        bridge = Bridge(wallet, tmp_path / "state", "full")
        bridge.bind("slack", "channel", "owner", wallet.task["iss"], "account")
        token, _, _, _, _ = await bridge.issue("slack", "channel", "owner", "task", "request_narrow")
        with pytest.raises(BridgeError):
            await bridge.confirm(token, "slack", "channel", "owner", {"budget_max": 10})
        assert not wallet.calls
        bridge.close()
    asyncio.run(run())


def test_bridge_requires_narrowing_or_owner_review_for_uncapped_dimensions(tmp_path):
    async def run():
        wallet = Wallet()
        wallet.task.update(
            jit_grant={"reason": "read", "requested_limit": None, "requested_budget_max": None,
                       "requested_ttl_secs": None},
            required_acknowledgements=["no_call_limit", "no_expiry"],
        )
        bridge = Bridge(wallet, tmp_path / "state", "full")
        bridge.bind("slack", "channel", "owner", wallet.task["iss"], "account")
        with pytest.raises(BridgeError, match="Narrow all"):
            await bridge.issue("slack", "channel", "owner", "task", "approve_one")
        first, *_ = await bridge.issue("slack", "channel", "owner", "task", "request_narrow")
        second, *_ = await bridge.confirm(first, "slack", "channel", "owner",
                                         {"limit_calls": 1, "expires_in": 60})
        await bridge.decide(second, "slack", "channel", "owner")
        assert wallet.calls == [("task", {"credential_handle":"account", "limit_calls":1, "expires_in":60})]
        bridge.close()
    asyncio.run(run())
