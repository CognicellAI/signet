"""Checks that the trace verifier rejects corrupted recorded wire evidence."""
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
import shutil
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("verify_cartridges", ROOT / "scripts/verify-cartridges.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)
SCENARIO = ROOT / "tests/fixtures/playground/scenarios/finbrief-s3"


class TraceVerificationTests(unittest.TestCase):
    def setUp(self):
        self.trace = json.loads((SCENARIO / "trace.json").read_text())

    def test_recorded_cedar_evidence(self):
        path = SCENARIO.parent / "support-refund-agent"
        trace = verify.read_json(path / "trace.json")
        verify.validate_cedar(trace, path)
        changed = copy.deepcopy(trace)
        changed["policies"][0]["source"] = "forbid(principal, action, resource);"
        with self.assertRaisesRegex(ValueError, "Cedar sources"):
            verify.validate_cedar(changed, path)
        capture = trace["frames"][-1]["capture"]["response"]
        export = json.loads(capture["body"])
        export["events"] = [e for e in export["events"] if e["event_type"] != "pdp.evaluated"]
        capture["body"] = json.dumps(export)
        with self.assertRaisesRegex(ValueError, "Cedar verdict mismatch"):
            verify.validate_cedar(trace, path)

    def test_original_trace_passes(self):
        verify.validate_finbrief(self.trace, SCENARIO / "cartridge.json")
        verify.validate_declared_invocations(self.trace, SCENARIO)

    def test_declared_invocation_rejects_wrong_input_or_state(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "cartridge.json").write_text((SCENARIO / "cartridge.json").read_text())
            beats = json.loads((SCENARIO / "beats.json").read_text())
            for field in ("args", "state"):
                changed = copy.deepcopy(beats)
                if field == "args":
                    changed["beats"][0]["args"]["key"] = "reports/other.csv"
                else:
                    changed["beats"][0]["expect"]["state"] = "TASK_STATE_COMPLETED"
                (path / "beats.json").write_text(json.dumps(changed))
                with self.subTest(field=field), self.assertRaises(ValueError):
                    verify.validate_declared_invocations(self.trace, path)

    def test_metadata_rejects_unsupported_or_unexecutable_beats(self):
        schema = json.loads(verify.SCHEMA.read_text())
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scenario = root / SCENARIO.name
            shutil.copytree(SCENARIO, scenario)
            (root / "index.json").write_text(json.dumps({"version": 1, "scenarios": [scenario.name]}))
            original = json.loads((scenario / "beats.json").read_text())
            with patch.object(verify, "SCENARIOS", root):
                verify.validate_metadata(scenario, schema)
                for mutation in ("action", "missing_args", "operation", "retry_first", "expect", "wrong_expectation", "false_expectation", "ttl_without_state"):
                    beats = copy.deepcopy(original)
                    first = beats["beats"][0]
                    if mutation == "action":
                        first["action"] = "simulate"
                    elif mutation == "missing_args":
                        del first["args"]
                    elif mutation == "operation":
                        first["operation"] = "unregistered.operation"
                    elif mutation == "retry_first":
                        first["action"] = "retry_previous"
                        del first["args"]
                    elif mutation == "expect":
                        first["expect"]["http_staus"] = 200
                    elif mutation == "wrong_expectation":
                        first["expect"]["same_task"] = True
                    elif mutation == "false_expectation":
                        first["expect"]["expired"] = False
                    else:
                        first["expect"] = {"http_status": 200, "max_ttl_secs": 60}
                    (scenario / "beats.json").write_text(json.dumps(beats))
                    with self.subTest(mutation=mutation), self.assertRaises((ValueError, verify.jsonschema.ValidationError)):
                        verify.validate_metadata(scenario, schema)

    def test_modified_signed_and_tampered_bodies_fail(self):
        for beat in ("request-report", "tamper-body"):
            with self.subTest(beat=beat):
                trace = copy.deepcopy(self.trace)
                frame = next(frame for frame in trace["frames"] if frame["beat"] == beat)
                frame["capture"]["request"]["body"] += "x"
                with self.assertRaises(ValueError):
                    verify.validate_finbrief(trace, SCENARIO / "cartridge.json")

    def test_missing_expiry_capture_fails(self):
        self.trace["frames"] = [frame for frame in self.trace["frames"] if frame["beat"] != "expired-retry"]
        with self.assertRaises(ValueError):
            verify.validate_finbrief(self.trace, SCENARIO / "cartridge.json")

    def test_signature_verifier_rejects_changed_signature(self):
        verifier = ROOT / "target/debug/examples/verify_playground_trace"
        if not verifier.is_file():
            self.skipTest("build the verify_playground_trace example first")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "trace.json"
            path.write_text(json.dumps(self.trace))
            self.assertEqual(subprocess.run([verifier, path], capture_output=True).returncode, 0)
            frame = next(frame for frame in self.trace["frames"] if frame["beat"] == "request-report")
            headers = frame["capture"]["request"]["headers"]
            value = headers["signature"]
            offset = value.index(":") + 1
            headers["signature"] = value[:offset] + ("A" if value[offset] != "A" else "B") + value[offset + 1:]
            path.write_text(json.dumps(self.trace))
            self.assertNotEqual(subprocess.run([verifier, path], capture_output=True).returncode, 0)

    def test_demo_pack_rejects_changed_manifest(self):
        verifier = ROOT / 'target/debug/examples/verify_playground_trace'
        if not verifier.is_file():
            self.skipTest('build the verify_playground_trace example first')
        source = ROOT / 'tests/fixtures/playground/scenarios/coding-agent-firewall'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / source.name
            shutil.copytree(source, path)
            verify.verify_demo_packs(verifier, path)
            manifest = path / 'pack/slack/slack.chat.post.v1.json'
            document = json.loads(manifest.read_text())
            document['description'] += ' Changed.'
            manifest.write_text(json.dumps(document))
            with self.assertRaisesRegex(ValueError, 'demo pack verification failed'):
                verify.verify_demo_packs(verifier, path)

    def test_refund_trace_rejects_pii_and_duplicate_dispatch(self):
        path = ROOT / "tests/fixtures/playground/scenarios/support-refund-agent"
        trace = json.loads((path / "trace.json").read_text())
        verify.validate_refund(trace, path / "cartridge.json")
        for mutation in ("pii", "dispatch"):
            with self.subTest(mutation=mutation):
                changed = copy.deepcopy(trace)
                if mutation == "pii":
                    changed["projected_response"]["customer_email"] = "decoy@example.invalid"
                else:
                    changed["mock_requests"].append("POST https://api.stripe.com/v1/refunds")
                with self.assertRaises(ValueError):
                    verify.validate_refund(changed, path / "cartridge.json")

    def test_provider_mock_changes_invalidate_recorded_evidence(self):
        for name, validator, key in (
            ('support-refund-agent', verify.validate_refund, 'POST https://api.stripe.com/v1/refunds'),
            ('coding-agent-firewall', verify.validate_coding, 'POST https://api.github.com/repos/org/app/issues/42/comments'),
        ):
            with self.subTest(scenario=name), tempfile.TemporaryDirectory() as directory:
                source = ROOT / 'tests/fixtures/playground/scenarios' / name
                path = Path(directory) / name
                shutil.copytree(source, path)
                trace = json.loads((path / 'trace.json').read_text())
                validator(trace, path / 'cartridge.json')
                mocks = json.loads((path / 'mock-provider.json').read_text())
                mocks[key]['body']['unexpected_change'] = True
                (path / 'mock-provider.json').write_text(json.dumps(mocks))
                with self.assertRaisesRegex(ValueError, 'differs from cartridge mock'):
                    validator(trace, path / 'cartridge.json')

    def test_declared_reason_must_belong_to_its_invocation(self):
        path = ROOT / 'tests/fixtures/playground/scenarios/coding-agent-firewall'
        trace = json.loads((path / 'trace.json').read_text())
        verify.validate_declared_invocations(trace, path)
        event_frame = next(frame for frame in trace['frames'] if frame['beat'] == 'security-events')
        body = json.loads(event_frame['capture']['response']['body'])
        for event in body['events']:
            if event.get('request_id') == 'comment-on-issue' and event.get('reason_code') == 'write_needs_approval':
                event['request_id'] = 'different-request'
        event_frame['capture']['response']['body'] = json.dumps(body)
        with self.assertRaisesRegex(ValueError, 'decision reason is missing'):
            verify.validate_declared_invocations(trace, path)

    def test_coding_trace_rejects_unapproved_dispatch(self):
        path = ROOT / "tests/fixtures/playground/scenarios/coding-agent-firewall"
        trace = json.loads((path / "trace.json").read_text())
        verify.validate_coding(trace, path / "cartridge.json")
        trace["mock_requests"].append("POST https://slack.com/api/chat.postMessage")
        with self.assertRaises(ValueError):
            verify.validate_coding(trace, path / "cartridge.json")


if __name__ == "__main__":
    unittest.main()
