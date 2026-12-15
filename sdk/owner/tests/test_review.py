import asyncio
from unittest.mock import AsyncMock

import pytest

from signet_owner import OwnerError
from signet_owner import cli
from signet_owner.review import PENDING, review_task


def pending(**changes):
    return {
        "jit_grant": {"reason":"post","requested_limit":1,"requested_budget_max":None,"requested_ttl_secs":600},
        "required_acknowledgements": [], "id": "task", "state": PENDING, "op": "github.issue.comment.v1", "iss": "did:example:agent",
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
    task = pending(grant_id="grant",decision={"verdict":"step_up","evidence":{
        "used_calls":3,"limit_calls":5,"budget_spent":65,"budget_max":80,"cost":4,"unit":"units","grant_unit":"units",
        "evaluated_at":1,"expires_at":100}}, jit_grant={"requested_limit": 999, "requested_budget_max": 9999})
    grant.update(used_calls=4, budget_spent=70)
    rows = dict(review_task(task, None, grant))
    historical = dict(review_task(pending(grant_id="grant"), None, grant))
    assert historical["Budget spent / maximum"] == "Unknown"
    assert rows["Grant target.issue"] == "1"
    assert rows["Calls used / limit"] == "3 / 5"
    assert rows["Budget spent / maximum"] == "65 / 80 units"
    assert rows["Grant expires"] == "grant expiry"
    assert "Requested call limit" not in rows


def test_terminal_retries_local_input_and_reconciles_stale_decisions(monkeypatch, capsys):
    client = AsyncMock()
    task = pending()
    monkeypatch.setattr(cli.time, "time", lambda: 123)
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
    client.approve.assert_awaited_once_with("task", {"credential_handle": "fixture"}, acknowledgements=[], reviewed_at=123)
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
    outcome = asyncio.run(cli.prompt_decision(client, pending(grant_id="grant"), [], grant_available=True, reviewed_at=123))
    assert outcome == "Approved"
    assert all("narrow" not in prompt for prompt in prompts)
    client.approve.assert_awaited_once_with("task", {})


def test_review_identifies_all_step_up_revisions_before_consent():
    task = pending(decision={"step_up_policy_ids": ["mandatory@1", "review@3"]})
    assert dict(review_task(task, None, None))["Approval required by"] == "mandatory@1, review@3"


def test_cli_no_implicit_review(monkeypatch):
    client = AsyncMock()
    client.__aenter__.return_value = client
    client.prepare.return_value = {"review_digest": "digest", "references": [], "required_acknowledgements": {}}
    monkeypatch.setattr(cli, "OwnerClient", lambda **kwargs: client)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)
    args = cli.command_parser().parse_args(["policies", "rm", "review"])
    with pytest.raises(ValueError):
        asyncio.run(cli.run(args))
    client.confirm.assert_not_awaited()
    args = cli.command_parser().parse_args(["policies", "rm", "review", "--review-digest", "digest",
                                            "--confirm-delete", "review"])
    client.confirm.return_value = {}
    asyncio.run(cli.run(args))
    client.confirm.assert_awaited_once_with({"delete":"review"}, "digest", confirm_delete="review", acknowledgements={})


def test_checked_amounts_and_cutoffs():
    from signet_owner.authoring import cutoff, minor_units
    assert minor_units("2000.01", 2) == 200001
    for invalid in ["0.001", "2e3", "-1", "999999999999999999"]:
        with pytest.raises(ValueError):
            minor_units(invalid, 2)
    assert cutoff("2026-12-19T00:00", "America/Chicago")["utc"] == "2026-12-19T06:00:00+00:00"
    for invalid in ["2026-03-08T02:15","2026-11-01T01:15"]:
        with pytest.raises(ValueError):
            cutoff(invalid, "America/Chicago")


def test_explanations_separate_remote_and_local_and_do_not_authorize_overages():
    from signet_owner.review import explain
    for check, label in [("denied", "Denied"), ("timeout", "Timed out"), ("invalid_or_unavailable", "Invalid response or unavailable")]:
        result = dict(explain({"verdict": "deny", "external_check": check}))
        assert result["Local decision"] == "Allowed locally"
        assert result["External check"] == label
    rows = dict(explain({"verdict":"deny", "step_up_policy_ids":["review@1"], "reason_code":"arbitrary",
                         "evidence":{"unit":"USD_MINOR", "grant_unit":"USD_MINOR", "money":{"currency":"USD","digits":2},
                                     "cost":120000,"budget_max":200000,"budget_spent":90000,
                                     "limit_calls":2,"used_calls":1,"evaluated_at":123,"expires_at":234}}))
    assert rows["Local decision"] == "Blocked" and "Required approvals" not in rows
    assert rows["Cost"] == "1,200.00 USD · 1,100.00 USD remaining"
    assert "extra 100.00 USD" in rows["Total limit"]
    assert "Unknown" in dict(explain(None))["Local decision"]

def test_explanation_uses_recorded_units_and_skipped_revisions():
    from signet_owner.review import explain
    evidence = {"unit":"SECONDS", "grant_unit":"BYTES", "cost":10, "budget_max":15,
                "budget_spent":8, "limit_calls":2, "used_calls":2, "evaluated_at":1,"expires_at":2}
    rows = dict(explain({"verdict":"deny","reason_code":"grant_calls_exhausted",
                         "evidence":evidence, "applicable_policy_revisions":["limit@1","ask@1"],
                         "evaluated_policy_revisions":["ask@1"]}))
    assert rows["Skipped revisions"] == "limit@1"
    assert rows["Evaluated revisions"] == "ask@1"
    assert "SECONDS" in rows["Budget"] and "BYTES" in rows["Budget"]
    assert "Cost" not in rows and "Total limit" not in rows


def test_duplicate_grant_keys_cannot_be_collapsed_by_the_companion():
    from signet_owner.authoring import read_json
    with pytest.raises(ValueError, match="Duplicate"):
        read_json('{"grant":{"limit_calls":1,"limit_calls":null}}')


def test_terminal_standing_consent_requires_each_dimension(monkeypatch):
    client = AsyncMock()
    task = pending(jit_grant={"reason":"watch","requested_limit":None,"requested_budget_max":None,
                              "requested_ttl_secs":None}, required_acknowledgements=["no_call_limit","no_expiry"])
    for answers, expected in [(["n","y","n"],"Skipped"),(["n","y","y"],"Approved")]:
        replies = iter(["a", "fixture", *answers])
        monkeypatch.setattr(cli, "prompt", lambda _: next(replies))
        assert asyncio.run(cli.prompt_decision(client, task, ["fixture"], grant_available=False, reviewed_at=123)) == expected
    client.approve.assert_awaited_once_with("task", {"credential_handle":"fixture"},
                                          acknowledgements=["no_call_limit","no_expiry"], reviewed_at=123)


@pytest.mark.parametrize("metered", [False, True])
def test_standing_explanations_keep_metering_and_usage(metered):
    from signet_owner.review import explain
    facts = {"limit_calls":None, "used_calls":9, "budget_max":None, "budget_spent":81 if metered else 0,
             "cost":9 if metered else 0, "metered":metered, "unit":"units", "grant_unit":"units",
             "expires_at":None, "evaluated_at":123}
    rows = dict(explain({"verdict":"allow", "evidence":facts}))
    assert rows["Deadline"] == "Until revoked"
    assert rows["Calls remaining at evaluation"] == "No call limit"
    if metered:
        assert "81" in rows["Budget"] and "No budget limit" in rows["Budget"]
    else:
        assert rows["Budget"] == "Not metered"


def test_delayed_terminal_confirmation_keeps_the_review_deadline(monkeypatch):
    client = AsyncMock()
    task = pending()
    async def events():
        yield {"kind":"reconcile", "tasks":[task], "recent_events":[]}
    client.events = events
    client.accounts.return_value = [{"handle":"fixture", "operations":[task["op"]]}]
    client.agents.return_value = client.grants.return_value = []
    answers = iter(["a", "fixture"])
    clock = [100]
    monkeypatch.setattr(cli.time, "time", lambda: clock[0])
    def answer(_):
        clock[0] += 20
        return next(answers)
    monkeypatch.setattr(cli, "prompt", answer)
    asyncio.run(cli.watch(client))
    assert clock[0] == 140
    assert client.approve.await_args.kwargs["reviewed_at"] == 100
