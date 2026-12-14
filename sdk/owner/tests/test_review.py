import asyncio
from unittest.mock import AsyncMock

import pytest

from signet_owner import OwnerError
from signet_owner import cli
from signet_owner.review import PENDING, review_task


def pending(**changes):
    return {
        "id": "task", "state": PENDING, "op": "github.issue.comment.v1", "iss": "did:example:agent",
        "action": "invoke", "payload": {"args": {"body": "Post this comment"}}, "expires_utc": "decision deadline",
    } | changes


@pytest.mark.parametrize("summary,audit,expected", [
    ({"amount_cents": 200, "currency": "usd"}, "stripe:charge:ch_example", {"Action.amount_cents": "200", "Action.currency": "usd"}),
    ({"body": "Post this comment"}, "github:issue:acme/repo#1", {"Action.body": "Post this comment"}),
])
def test_review_keeps_invocation_details_next_to_audit_target(summary, audit, expected):
    task = pending(approval_summary=summary)
    rows = dict(review_task(task, None, None, {"target_ref": audit}))
    assert rows["Target"] == audit
    assert expected.items() <= rows.items()


def test_legacy_summary_fallback_keeps_arguments_when_only_audit_is_available():
    rows = dict(review_task(pending(), None, None, {"target_ref": "github:issue:acme/repo#1"}))
    assert rows["Action.body"] == "Post this comment"


def test_standing_grant_review_uses_matched_scope_and_limits():
    grant = {
        "id": "grant", "target": {"issue": 1}, "used_calls": 3, "limit_calls": 5,
        "budget_spent": 65, "budget_max": 80, "expires_utc": "grant expiry", "credential_handle": "fixture",
    }
    task = pending(grant_id="grant", jit_grant={"requested_limit": 999, "requested_budget_max": 9999})
    rows = dict(review_task(task, None, grant))
    assert rows["Grant target.issue"] == "1"
    assert rows["Calls used / limit"] == "3 / 5"
    assert rows["Budget spent / maximum"] == "65 / 80"
    assert rows["Grant expires"] == "grant expiry"
    assert "Requested call limit" not in rows


def test_terminal_retries_local_input_and_reconciles_stale_decisions(monkeypatch, capsys):
    client = AsyncMock()
    task = pending()
    async def events():
        yield {"kind": "reconcile", "tasks": [task], "recent_events": []}
    client.events = events
    client.accounts.return_value = [{"handle": "fixture", "operations": [task["op"]]}]
    client.agents.return_value = client.grants.return_value = client.recent_events.return_value = []
    client.approve.side_effect = OwnerError(400, "Decision already made")
    client.tasks.return_value = [pending(id="next")]
    replies = iter(["a", "invalid", "n", "fixture", "nonnumeric", "a", "fixture", "d"])
    monkeypatch.setattr(cli, "prompt", lambda _: next(replies))
    asyncio.run(cli.watch(client))
    client.approve.assert_awaited_once_with("task", {"credential_handle": "fixture"})
    client.tasks.assert_awaited_once_with(state=PENDING)
    client.deny.assert_awaited_once_with("next")
    output = capsys.readouterr()
    assert "Approved" not in output.out
    assert "Decision already made" in output.err


def test_terminal_step_up_offers_only_supported_actions(monkeypatch):
    client = AsyncMock()
    prompts = []
    replies = iter(["n", "a"])

    def answer(prompt):
        prompts.append(prompt)
        return next(replies)

    monkeypatch.setattr(cli, "prompt", answer)
    outcome = asyncio.run(cli.prompt_decision(client, pending(grant_id="grant"), [], grant_available=True))
    assert outcome == "Approved"
    assert all("narrow" not in prompt for prompt in prompts)
    client.approve.assert_awaited_once_with("task", {})


def test_review_identifies_all_step_up_revisions_before_consent():
    task = pending(decision={"step_up_policy_ids": ["mandatory@1", "review@3"]})
    assert dict(review_task(task, None, None))["Approval required by"] == "mandatory@1, review@3"


def test_cli_revision_delete_reviews_only_the_selected_revision(monkeypatch):
    client = AsyncMock()
    client.__aenter__.return_value = client
    pinned = {"policy_id": "review", "policy_revision": "2"}
    client.policies.return_value = [
        {"policy_id": "review", "policy_revision": "1", "enabled": True},
        {**pinned, "enabled": False},
    ]
    client.grants.return_value = [{"id": "one"}, {"id": "two", "attachments": [pinned]}]
    monkeypatch.setattr(cli, "OwnerClient", lambda **kwargs: client)
    reviews = []
    monkeypatch.setattr(cli, "review_change", lambda change: reviews.append(change) or True)
    args = cli.command_parser().parse_args(["policies", "rm", "review", "--revision", "2"])
    asyncio.run(cli.run(args))
    assert reviews[0]["existing"] == [client.policies.return_value[1]]
    assert reviews[0]["affected_grants"] == ["two"]
    client.delete_policy.assert_awaited_once_with("review", "2")
