import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from governed import EXTENSION, governed_wallet_task, wallet_result
from jobs import Jobs
from protocol import RemoteError, ReviewFailed, analyze


class GovernedReview(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config = {"database": self.tmp.name + "/jobs.db", "accounts": {"alice": {}, "carol": {}},
                       "peer_agent": {}, "week_seconds": 60}
        with patch("jobs.threading.Thread.start"):
            self.jobs = Jobs(self.config)
        self.jobs.connect("alice", "https://alice.example/a2a", "did:webvh:alice")
        self.jobs.update("alice", request_id="review-1", review_context="context")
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
        self.assertNotEqual(self.jobs.get("carol")["review_context"], self.jobs.get("alice")["review_context"])
        self.assertNotEqual(self.jobs.get("alice")["analysis_context"], self.jobs.get("alice")["review_context"])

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

    def test_reads_a_fenced_result_from_streamed_text_parts(self):
        parent = {"artifacts": [{"parts": [
            {"text": "```json\n"}, {"text": '{"task":{"id":"t","status":{"state":"TASK_STATE_COMPLETED"}}}'},
            {"text": "\n```"}]}]}
        self.assertEqual(wallet_result(parent)["id"], "t")
        parent["artifacts"][0]["parts"].insert(0, {"text": "Here is a second result:"})
        with self.assertRaises(ReviewFailed):
            wallet_result(parent)

    def test_accepts_a_wrapped_peer_refusal(self):
        parent = {"artifacts": [{"parts": [{"text": '{"task":{"error":"access_denied"}}'}]}]}
        with self.assertRaises(RemoteError) as denied:
            wallet_result(parent)
        self.assertEqual((denied.exception.code, denied.exception.reason), (403, "access_denied"))

    @patch("protocol.call", return_value={"message": {"parts": [{"text": "Receivables"}]}})
    def test_analysis_delivery_id_is_stable_and_fits_the_staging_contract(self, rpc):
        agent = {"peer_agent": {"url": "https://agent.example/a2a"}}
        for _ in range(2):
            analyze(agent, b"account,variance_usd", "x" * 32, self.jobs.get("alice")["analysis_context"])
        ids = [c.args[2]["message"]["messageId"] for c in rpc.call_args_list]
        self.assertEqual(ids[0], ids[1])
        self.assertEqual(len(ids[0]), 36)

    def test_retried_review_saved_once(self):
        self.jobs.update("alice", status="Reading close", issued=1)
        self.jobs.record_review("alice", 1, "review-1", "Finding")
        self.jobs.record_review("alice", 1, "review-1", "Alternative")
        self.assertEqual(len(self.jobs.reviews("alice")), 1)
        self.assertEqual(self.jobs.get("alice")["summary"], "Finding")
