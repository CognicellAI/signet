import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from governed import EXTENSION, governed_wallet_task
from jobs import Jobs
from protocol import ReviewFailed


class GovernedReview(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config = {"database": self.tmp.name + "/jobs.db", "accounts": {"alice": {}, "carol": {}},
                       "kennel": {}, "week_seconds": 60}
        with patch("jobs.threading.Thread.start"):
            self.jobs = Jobs(self.config)
        self.jobs.connect("alice", "https://alice.example/a2a", "did:webvh:alice")
        self.jobs.update("alice", request_id="review-1")
        self.parent = {"id": "parent", "contextId": "context",
                       "status": {"state": "TASK_STATE_AUTH_REQUIRED"}}

    def step(self):
        return governed_wallet_task(self.jobs, "alice", self.jobs.get("alice"), {"action": "invoke"})

    @patch("governed.agent_rpc")
    def test_approval_resumes_the_bound_parent(self, rpc):
        completed = {**self.parent, "status": {"state": "TASK_STATE_COMPLETED"},
                     "artifacts": [{"parts": [{"text": '{"task":{"id":"wallet-task","status":{"state":"TASK_STATE_COMPLETED"}}}'}]}]}
        rpc.side_effect = [{"task": self.parent}, self.parent, {"task": completed}]
        self.assertEqual(self.step()["status"]["state"], "TASK_STATE_AUTH_REQUIRED")
        declaration = rpc.call_args.args[2]["message"]["metadata"][EXTENSION]
        self.assertEqual(declaration["url"], "https://alice.example/a2a")
        self.assertEqual(declaration["did"], "did:webvh:alice")
        self.jobs.update("alice", next_wake=0)
        self.assertEqual(self.step()["id"], "wallet-task")
        method, params = rpc.call_args.args[1:]
        self.assertEqual(method, "SendMessage")
        self.assertEqual(params["message"]["taskId"], "parent")
        self.assertEqual(params["message"]["contextId"], "context")
        self.assertNotIn("metadata", params["message"])
        self.assertIsNone(self.jobs.get("carol")["parent_task_id"])

    @patch("governed.agent_rpc")
    def test_lost_first_response_stops_duplicate_dispatch(self, rpc):
        rpc.side_effect = TimeoutError()
        with self.assertRaises(TimeoutError):
            self.step()
        with self.assertRaisesRegex(ReviewFailed, "Unconfirmed"):
            self.step()
        rpc.assert_called_once()

    @patch("governed.agent_rpc")
    def test_rejects_different_context_on_poll(self, rpc):
        rpc.side_effect = [{"task": self.parent}, {**self.parent, "contextId": "unrelated"}]
        self.step()
        with self.assertRaisesRegex(ReviewFailed, "identity changed"):
            self.step()

    def test_retried_review_saved_once(self):
        self.jobs.update("alice", status="Reading close", issued=1)
        self.jobs.record_review("alice", 1, "review-1", "Finding")
        self.jobs.record_review("alice", 1, "review-1", "Alternative")
        self.assertEqual(len(self.jobs.reviews("alice")), 1)
        self.assertEqual(self.jobs.get("alice")["summary"], "Finding")
