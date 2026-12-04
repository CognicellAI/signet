import io
import json
import os
import runpy
import unittest
from argparse import Namespace
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch


runner = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "scripts/accept-kennel.py")
)
response_texts = runner["response_texts"]


class KennelAcceptanceTests(unittest.TestCase):
    def test_streamed_url_in_one_artifact(self):
        task = {
            "artifacts": [{"parts": [{"text": "https://store."}, {"text": "example/object"}]}],
            "history": [{"role": "ROLE_USER", "parts": [{"text": "caller input"}]}],
        }
        for result in (task, {"task": task}):
            self.assertEqual(list(response_texts(result)), ["https://store.example/object"])

    def test_artifact_and_nontext_boundaries(self):
        result = {
            "task": {
                "artifacts": [
                    {"parts": [{"text": "first"}, {"raw": "AA=="}, {"text": "second"}]},
                    {"parts": [{"text": "third"}]},
                ],
                "status": {"message": {"role": "ROLE_USER", "parts": [{"text": "user"}]}},
            }
        }
        self.assertEqual(list(response_texts(result)), ["first", "second", "third"])

    def test_direct_agent_message(self):
        message = {"role": "ROLE_AGENT", "parts": [{"text": "one"}, {"text": " two"}]}
        self.assertEqual(list(response_texts({"message": message})), ["one two"])


class KennelRecipeTests(unittest.TestCase):
    def run_denial_check(self, reply, port=18080):
        args = Namespace(agent_url="https://agent.example/a2a", gateway_port=port,
                         object_url="http://127.0.0.1:9000/bucket/key", bucket="bucket",
                         key="key", sha256="0" * 64, expect_wallet_denial=True)
        task = {"artifacts": [{"parts": [{"text": reply}]}]}
        check = runner["check"]
        with patch.dict(os.environ, SIGNET_A2A_BEARER="fixture"), redirect_stdout(io.StringIO()):
            with patch.dict(check.__globals__, request=self.fake_request(task, port)):
                check(args)

    def fake_request(self, task, port):
        def rpc(opener, url, headers, payload):
            self.assertEqual(url, f"http://127.0.0.1:{port}/a2a")
            self.assertEqual(headers["Host"], "agent.example")
            self.assertEqual(payload["method"], "SendMessage")
            return json.dumps({"result": {"task": task}}).encode()
        return rpc

    def test_wallet_denial_over_dev_gateway(self):
        self.run_denial_check("Wallet declined the request or could not confirm its outcome.")

    def test_inconclusive_response_or_returned_capability_fails(self):
        for reply in ["tool unavailable", "Wallet declined the request. https://store/key?X-Amz-Signature=abc"]:
            with self.subTest(reply=reply), self.assertRaises(RuntimeError):
                self.run_denial_check(reply)

    def test_invalid_gateway_port(self):
        with self.assertRaises(ValueError):
            self.run_denial_check("unused", port=65536)
