import asyncio
import time
from signet_bridge.feed import ApprovalFeed, render


def task(state="TASK_STATE_AUTH_REQUIRED"):
    return {
        "id": "t",
        "iss": "did:webvh:x:agent.example",
        "state": state,
        "action": "invoke",
        "payload": {"args": {"secret": "do-not-send"}},
        "op": "read",
        "approval_summary": {"resource": "report"},
        "expires_at": int(time.time()) + 100,
        "expires_utc": "soon",
    }


def test_render_excludes_raw_arguments_and_reason():
    t = task()
    t["jit_grant"] = {
        "reason": "do-not-send",
        "requested_limit": 1,
        "requested_budget_max": None,
        "requested_ttl_secs": 60,
    }
    lines = render(t, None, None)
    assert ("Action.resource", "report") in lines
    assert "do-not-send" not in repr(lines)


def test_reconcile_discovers_missed_task_and_closes_once():
    class Wallet:
        async def agents(self):
            return []

        async def grants(self):
            return []

    class Sink:
        def __init__(self):
            self.calls = []

        async def pending(self, task_id, lines):
            self.calls.append(("pending", task_id))

        async def closed(self, task_id, state):
            self.calls.append((state, task_id))

    async def run():
        sink = Sink()
        feed = ApprovalFeed(Wallet(), sink)
        await feed.reconcile([])
        await feed.reconcile([task()])
        await feed.reconcile([task()])
        await feed.reconcile([task("TASK_STATE_COMPLETED")])
        assert sink.calls == [("pending", "t"), ("TASK_STATE_COMPLETED", "t")]

    asyncio.run(run())


def test_event_stream_reconnect_snapshot_reconciles_missed_pause():
    class Wallet:
        async def agents(self):
            return []

        async def grants(self):
            return []

        async def events(self):
            yield {"kind": "reconcile", "tasks": [], "recent_events": []}
            # OwnerClient reopens its stream and provides a new snapshot.
            yield {"kind": "reconcile", "tasks": [task()], "recent_events": []}
            yield {
                "kind": "reconcile",
                "tasks": [task("TASK_STATE_REJECTED")],
                "recent_events": [],
            }

    class Sink:
        def __init__(self):
            self.calls = []

        async def pending(self, task_id, lines):
            self.calls.append(("pending", task_id))

        async def closed(self, task_id, state):
            self.calls.append((state, task_id))

    async def run():
        sink = Sink()
        await ApprovalFeed(Wallet(), sink).run()
        assert sink.calls == [("pending", "t"), ("TASK_STATE_REJECTED", "t")]

    asyncio.run(run())


def test_complete_rendered_card_golden():
    t = {
        "id": "t",
        "iss": "did:webvh:abc:agent.example",
        "state": "TASK_STATE_AUTH_REQUIRED",
        "action": "invoke",
        "op": "reports.read.v1",
        "payload": {"args": {"secret": "NEVER_DISPLAY"}},
        "approval_summary": {"report": "quarterly", "region": "us"},
        "expires_utc": "2030-01-01T00:00:00Z",
        "jit_grant": {
            "reason": "NEVER_DISPLAY",
            "requested_limit": 3,
            "requested_budget_max": 500,
            "requested_ttl_secs": 300,
        },
    }
    agent = {
        "did": t["iss"],
        "app_origin": "https://agent.example",
        "account_label": "Work",
    }
    assert render(t, agent, None) == [
        ("Local decision", "Unknown · no recorded evidence"),
        ("Agent DID", "did:webvh:abc:agent.example"),
        ("App origin", "https://agent.example"),
        ("Account label", "Work"),
        ("Credential", "Select on approval"),
        ("Operation", "reports.read.v1"),
        ("Action.report", "quarterly"),
        ("Action.region", "us"),
        ("Future approvals", "Recurring use requires approval unless you explicitly choose unattended use"),
        ("Requested call limit", "3"),
        ("Requested budget maximum", "500"),
        ("Requested duration", "300 seconds"),
        ("Artifact lifetime", "Wallet executed"),
        ("Approval deadline", "2030-01-01T00:00:00Z"),
    ]
