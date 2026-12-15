"""Exercise the example's owner flow without credentials or network access."""
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from web import KEY, LIMIT, TERM, Web


class Consent(unittest.TestCase):
    def setUp(self):
        page = self.page = Web.__new__(Web)
        page.cfg = {"accounts":{"alice":{"bucket":"reports","handle":"s3"}}, "agent_did":"agent",
                    "app_origin":"https://example.test", "labels":{"alice":"Alice"}}
        page.app = False
        page.user = "alice"
        page.session = {"csrf":"fixture"}
        page.page = Mock()
        page.redirect = Mock()
        page.path = "/approve"
        page.data = {"id":"task", "reviewed_at":"123", "limit":"2"}
        self.task = {"id":"task","action":"invoke","iss":"agent","op":"s3.presign.get.v1",
                     "approval_current":True,"decision":{"decision_id":"d"},"canonical_request_digest":"r",
                     "required_acknowledgements":[], "payload":{"args":{"bucket":"reports","key":KEY}},
                     "jit_grant":{"requested_limit":LIMIT,"requested_ttl_secs":TERM,"requested_budget_max":None}}
        page.owner = Mock(side_effect=lambda path, *args: {
            "tasks?state=TASK_STATE_AUTH_REQUIRED":{"tasks":[self.task]}, "tasks":{"tasks":[]},
            "grants":{"grants":[]}, "agents":{"agents":[]},
        }.get(path, {}))

    def test_future_use_requires_a_separate_choice(self):
        with patch("web.time.time", return_value=123):
            self.page.dashboard()
        _, html, refresh = self.page.page.call_args.args
        self.assertFalse(refresh)
        self.assertIn("Issue one download link now", html)
        self.assertIn('name="unattended" value="yes">', html)
        self.assertIn('name="reviewed_at" value="123"', html)
        for value in (None, "yes"):
            if value:
                self.page.data["unattended"] = value
            self.page.wallet_action()
            path, choices = self.page.owner.call_args.args
            self.assertEqual(path, "tasks/task/approve")
            self.assertEqual(choices["step_up"], value is None)
            self.assertEqual(choices["consent"]["reviewed_at"], 123)

    def test_follow_up_approval_cannot_change_the_grant(self):
        self.task.update(grant_id="existing", credential_handle="s3")
        self.task.pop("jit_grant")
        self.page.data["unattended"] = "yes"
        self.page.wallet_action()
        self.page.owner.assert_called_with("tasks/task/approve", {})
