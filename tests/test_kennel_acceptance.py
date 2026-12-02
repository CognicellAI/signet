import runpy
import unittest
from pathlib import Path


response_texts = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "scripts/accept-kennel.py")
)["response_texts"]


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
