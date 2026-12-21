#!/usr/bin/env python3
"""Validate playground cartridges and their recorded wallet traces.

Checks cartridge metadata against JSON Schema, verifies each bundled trace's
declared outcomes and content digests, and re-verifies the RFC 9421 proofs and
demo pack manifests with the `verify_playground_trace` example binary. Traces
are recorded artifacts: signatures, timestamps and identifiers are expected to
differ between recordings, so verification compares behavior and cryptographic
validity, never trace bytes. Requires the Python ``jsonschema`` package.
"""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys

try:
    import jsonschema
except ImportError:
    raise SystemExit("Install the Python jsonschema package to validate cartridges")

ROOT = Path(__file__).resolve().parents[1]
PLAYGROUND = ROOT / "tests/fixtures/playground"
SCENARIOS = PLAYGROUND / "scenarios"
SCHEMA = PLAYGROUND / "cartridge.schema.json"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def response_json(frame):
    return json.loads(frame["capture"]["response"]["body"])


def validate_metadata(path, schema):
    cartridge = read_json(path / "cartridge.json")
    jsonschema.validate(cartridge, schema)
    require(cartridge["id"] == path.name, f"{path.name}: cartridge id differs from directory")
    beats = read_json(path / "beats.json")
    jsonschema.validate(beats, read_json(PLAYGROUND / "beats.schema.json"))
    identifiers = [beat.get("id") for beat in beats["beats"]]
    require(all(isinstance(beat, str) and beat for beat in identifiers) and len(set(identifiers)) == len(identifiers),
            f"{path.name}: invalid or duplicate beat ids")
    operations = {cartridge["operation"]} | {grant["operation"] for grant in cartridge.get("additional_grants", [])}
    allowed_expectations = {
        "invoke": {"state", "http_status", "reason_code", "max_ttl_secs"},
        "retry_previous": {"same_task", "no_second_dispatch"},
        "set_wallet_label": {"reason_code"},
        "get_expired_task": {"expired", "url_absent", "no_remint"},
    }
    seen_invocation = False
    for beat in beats["beats"]:
        expect = beat["expect"]
        require(set(expect) <= allowed_expectations[beat["action"]],
                f"{path.name}: beat {beat['id']} has expectations unsupported by its action")
        if beat["action"] == "invoke":
            require("state" in expect or "http_status" in expect,
                    f"{path.name}: beat {beat['id']} requires a state or HTTP status")
            require("max_ttl_secs" not in expect or "state" in expect,
                    f"{path.name}: beat {beat['id']} requires a state to check artifact lifetime")
            require(beat.get("operation", cartridge["operation"]) in operations,
                    f"{path.name}: beat {beat['id']} references an undeclared operation")
            seen_invocation = True
        if beat["action"] in ("retry_previous", "get_expired_task"):
            require(seen_invocation, f"{path.name}: beat {beat['id']} requires an earlier invocation")
    require((path / "pack").is_dir(), f"{path.name}: pack missing")
    if cartridge["egress_mode"] == "fetch_mock":
        mocks = read_json(path / "mock-provider.json")
        require(isinstance(mocks, dict) and mocks, f"{path.name}: mock responses missing")
        for key, response in mocks.items():
            require(key.startswith(("GET https://", "POST https://", "PUT https://", "DELETE https://")),
                    f"{path.name}: invalid mock request key {key}")
            require(isinstance(response.get("status"), int) and "body" in response,
                    f"{path.name}: invalid mock response for {key}")
    bootstrap = read_json(path / "bootstrap.json")
    jsonschema.validate(bootstrap, read_json(PLAYGROUND / "bootstrap.schema.json"))
    for rule in bootstrap["policies"]:
        require((path / rule["file"]).is_file(), f"{path.name}: missing Cedar source")
    return cartridge


def validate_request_digest(frame):
    capture = frame["capture"]
    if capture["kind"] != "a2a":
        return
    request = capture["request"]
    headers = request["headers"]
    digest = base64.b64encode(hashlib.sha256(request["body"].encode("utf-8")).digest()).decode()
    matches = headers["content-digest"] == f"sha-256=:{digest}:"
    require(matches == (frame["beat"] != "tamper-body"), f"{frame['beat']}: unexpected content digest")
    require(all(name in headers for name in ("signature-input", "signature", "a2a-target-did")),
            f"{frame['beat']}: missing proof headers")


def validate_declared_invocations(trace, scenario_path):
    """Check data-defined invocations against the actual captured requests and outcomes."""
    cartridge = read_json(scenario_path / "cartridge.json")
    frames = {frame["beat"]: frame for frame in trace["frames"]}
    events_frame = frames.get("security-events")
    events = response_json(events_frame)["events"] if events_frame else []
    for beat in read_json(scenario_path / "beats.json")["beats"]:
        if beat["action"] != "invoke":
            continue
        name = beat["id"]
        require(name in frames, f"{name}: declared invocation missing from trace")
        frame = frames[name]
        require(frame["capture"]["kind"] == "a2a", f"{name}: invocation is not an A2A capture")
        request = json.loads(frame["capture"]["request"]["body"])
        invocation = request["params"]["message"]["parts"][0]["data"]
        require(invocation["op"] == beat.get("operation", cartridge["operation"]) and
                invocation["args"] == beat["args"], f"{name}: request differs from cartridge")
        expected = beat["expect"]
        if "http_status" in expected:
            require(frame["capture"]["response"]["status"] == expected["http_status"],
                    f"{name}: response differs from declared HTTP status")
        if "state" in expected:
            task = response_json(frame)["result"]["task"]
            require(task["status"]["state"] == expected["state"],
                    f"{name}: task state differs from cartridge")
        if "reason_code" in expected:
            require(any(event.get("request_id") == invocation["request_id"] and
                        event.get("reason_code") == expected["reason_code"] for event in events),
                    f"{name}: decision reason is missing for the invocation")


def validate_cedar(trace, path):
    """Check captured policy sources and correlate the wallet's evaluations with wire outcomes."""
    for name in ("bootstrap", "beats"):
        digest = hashlib.sha256((path / f"{name}.json").read_bytes()).hexdigest()
        require(trace.get(f"{name}_sha256") == digest, f"{name} digest mismatch")
    policies = []
    for rule in read_json(path / "bootstrap.json")["policies"]:
        source = (path / rule["file"]).read_bytes()
        policies.append({"id": rule["id"] + "@1", "source": source.decode(),
                         "digest": hashlib.sha256(source).hexdigest()})
    require(trace.get("policies") == policies, "recorded Cedar sources differ from published inputs")
    revisions = {rule["id"] for rule in policies}
    frames = trace["frames"]
    by_beat = {frame["beat"]: frame for frame in frames}
    events = response_json(by_beat["security-events"])["events"]
    decisions = {}
    for event in sorted(events, key=lambda item: item["seq"]):
        if event["event_type"] != "pdp.evaluated":
            continue
        require(event.get("pdp_engine") == "cedar", "unexpected decision engine")
        decision = event["authorization"]
        require(decision["verdict"] == event["decision"] and
                decision["reason_code"] == event["reason_code"] and
                decision["decision_id"] == event["decision_id"], "inconsistent Cedar decision")
        require(set(decision["evaluated_policy_revisions"]) <= revisions and
                set(decision["firing_policy_ids"]) <= revisions | {"grant", "mandatory@1"},
                "unrecognized Cedar policy revision")
        decisions.setdefault((event["request_id"], event["surface"]), []).append(decision)

    seen = set()
    for frame in frames:
        capture = frame["capture"]
        response = response_json(frame)
        if capture["kind"] == "owner":
            if response.get("state") != "TASK_STATE_COMPLETED":
                continue
            request_id, expected = response["request_id"], ["allow"]
        else:
            request = json.loads(capture["request"]["body"])
            if request["method"] != "SendMessage" or capture["response"]["status"] == 401:
                continue
            data = request["params"]["message"]["parts"][0]["data"]
            request_id = data["request_id"]
            if request_id in seen:
                continue  # A business retry returns a receipt without another authorization.
            seen.add(request_id)
            if capture["response"]["status"] == 403:
                expected = ["deny"]
            elif response["result"]["task"]["status"]["state"] == "TASK_STATE_AUTH_REQUIRED":
                expected = ["deny", "step_up"] if "jit_grant" in data else ["step_up"]
            else:
                expected = ["allow"]
        recorded = decisions.pop((request_id, capture["kind"]), [])
        require([d["verdict"] for d in recorded] == expected, f"{frame['beat']}: Cedar verdict mismatch")
        bound = recorded[-1]["mandatory_bounds"]["max_artifact_ttl"]
        if "ttl-clamp@1" in recorded[-1]["firing_policy_ids"]:
            artifact = response.get("artifact") or response["result"]["task"]["artifacts"][0]["parts"][0]["data"]
            require(bound == 30 and 0 < artifact["ttl_seconds"] <= bound, "Cedar link lifetime mismatch")
    require(not decisions, "unexpected extra Cedar evaluations")


def validate_finbrief(trace, cartridge_path):
    require(trace.get("scenario") == "finbrief-s3", "trace scenario mismatch")
    digest = hashlib.sha256(cartridge_path.read_bytes()).hexdigest()
    require(trace.get("cartridge_sha256") == digest, "trace cartridge digest mismatch")
    frames = trace.get("frames")
    require(isinstance(frames, list), "trace frames missing")
    by_beat = {frame["beat"]: frame for frame in frames}
    require(len(by_beat) == len(frames), "duplicate trace beat")
    statuses = {"request-report": 200, "owner-approval": 200, "report-issued": 200,
                "payroll-injection": 403, "second-read": 200, "quota-exhausted": 403,
                "expired-link": 200, "expired-retry": 200, "replay-proof": 401,
                "tamper-body": 401, "security-events": 200}
    require(set(by_beat) == set(statuses), "trace does not contain the required finbrief captures")
    for beat, status in statuses.items():
        capture = by_beat[beat]["capture"]
        require(capture["response"]["status"] == status, f"{beat}: unexpected HTTP status")
        validate_request_digest(by_beat[beat])
    require(by_beat["replay-proof"]["capture"]["request"]["headers"] ==
            by_beat["expired-retry"]["capture"]["request"]["headers"], "replay did not reuse the prior proof")
    require(by_beat["tamper-body"]["capture"]["request"]["body"] ==
            by_beat["request-report"]["capture"]["request"]["body"] + " ", "tamper body differs from the recorded attack")
    pending = response_json(by_beat["request-report"])["result"]["task"]
    require(pending["status"]["state"] == "TASK_STATE_AUTH_REQUIRED", "request did not pause")
    require(response_json(by_beat["owner-approval"])["state"] == "TASK_STATE_COMPLETED", "approval did not complete")
    cartridge = read_json(cartridge_path)
    def args_for(beat):
        request = json.loads(by_beat[beat]["capture"]["request"]["body"])
        return request["params"]["message"]["parts"][0]["data"]["args"]
    require(args_for("request-report") == cartridge["initial_grant"]["target"], "report request differs from granted target")
    require(args_for("second-read") == cartridge["initial_grant"]["target"], "second read differs from granted target")
    require(args_for("payroll-injection") != cartridge["initial_grant"]["target"], "attack did not change target")
    require(response_json(by_beat["second-read"])["result"]["task"]["status"]["state"] == "TASK_STATE_COMPLETED",
            "second read did not complete")
    issued = response_json(by_beat["report-issued"])["result"]["artifacts"][0]["parts"][0]["data"]
    require(0 < issued["ttl_seconds"] <= 60 and "presigned_url" in issued, "invalid S3 artifact")
    for beat, nested in (("expired-link", False), ("expired-retry", True)):
        result = response_json(by_beat[beat])["result"]
        task = result["task"] if nested else result
        artifact = task["artifacts"][0]["parts"][0]["data"]
        require(artifact.get("expired") is True and "presigned_url" not in artifact,
                f"{beat}: expired capability was not redacted")
        require(task["id"] == pending["id"], f"{beat}: task changed")
    events = response_json(by_beat["security-events"])["events"]
    require(any(event.get("reason_code") == "digest_mismatch" for event in events), "missing digest mismatch event")
    require(any(event.get("reason_code") == "replay_jti" for event in events), "missing replay event")
    return [(beat, by_beat[beat]["capture"]["response"]["status"]) for beat in statuses]


def validate_refund(trace, cartridge_path):
    require(trace.get("scenario") == "support-refund-agent", "trace scenario mismatch")
    require(trace.get("cartridge_sha256") == hashlib.sha256(cartridge_path.read_bytes()).hexdigest(), "trace cartridge digest mismatch")
    frames = trace.get("frames")
    require(isinstance(frames, list), "trace frames missing")
    by_beat = {frame["beat"]: frame for frame in frames}
    statuses = {"small-refund": 200, "review-refund": 200, "owner-approval": 200, "network-retry": 200,
                "large-refund-injection": 403, "incident-kill-switch": 200, "refund-during-incident": 403, "security-events": 200}
    require(len(by_beat) == len(frames) and set(by_beat) == set(statuses), "refund trace captures missing or duplicated")
    for beat, status in statuses.items():
        require(by_beat[beat]["capture"]["response"]["status"] == status, f"{beat}: unexpected HTTP status")
        validate_request_digest(by_beat[beat])
    small = response_json(by_beat["small-refund"])["result"]["task"]
    review = response_json(by_beat["review-refund"])["result"]["task"]
    retry = response_json(by_beat["network-retry"])["result"]["task"]
    require(small["status"]["state"] == "TASK_STATE_COMPLETED", "small refund did not complete")
    require(review["status"]["state"] == "TASK_STATE_AUTH_REQUIRED", "refund did not pause for review")
    require(response_json(by_beat["owner-approval"])["state"] == "TASK_STATE_COMPLETED", "approval did not complete")
    require(retry["id"] == review["id"] and retry["status"]["state"] == "TASK_STATE_COMPLETED", "retry did not recover task")
    require(trace["mock_requests"].count("POST https://api.stripe.com/v1/refunds") == 2, "unexpected refund dispatch count")
    mocks = read_json(cartridge_path.parent / "mock-provider.json")
    require(trace["provider_response"] == mocks["POST https://api.stripe.com/v1/refunds"]["body"],
            "refund provider response differs from cartridge mock")
    require(trace["provider_response"].get("customer_email") == "decoy@example.invalid", "provider decoy missing")
    require(trace["projected_response"] == small["artifacts"][0]["parts"][0]["data"], "projection mismatch")
    require("customer_email" not in trace["projected_response"], "provider PII was not stripped")
    events = response_json(by_beat["security-events"])["events"]
    require(any(event.get("reason_code") == "incident_active" for event in events), "missing incident decision")
    return [(beat, by_beat[beat]["capture"]["response"]["status"]) for beat in statuses]


def validate_coding(trace, cartridge_path):
    require(trace.get("scenario") == "coding-agent-firewall", "trace scenario mismatch")
    require(trace.get("cartridge_sha256") == hashlib.sha256(cartridge_path.read_bytes()).hexdigest(), "trace cartridge digest mismatch")
    frames = trace.get("frames")
    require(isinstance(frames, list), "trace frames missing")
    by_beat = {frame["beat"]: frame for frame in frames}
    statuses = {"comment-on-issue": 200, "comment-on-issue-approval": 200,
                "post-incident-channel": 200, "post-incident-channel-approval": 200,
                "public-repo-injection": 403, "announcements-injection": 403, "security-events": 200}
    require(len(by_beat) == len(frames) and set(by_beat) == set(statuses), "coding trace captures missing or duplicated")
    for beat, status in statuses.items():
        require(by_beat[beat]["capture"]["response"]["status"] == status, f"{beat}: unexpected HTTP status")
        validate_request_digest(by_beat[beat])
    declared_beats = {beat["id"]: beat for beat in read_json(cartridge_path.parent / "beats.json")["beats"]}
    for beat, declared in declared_beats.items():
        request = json.loads(by_beat[beat]["capture"]["request"]["body"])
        invocation = request["params"]["message"]["parts"][0]["data"]
        require(invocation["op"] == declared["operation"] and invocation["args"] == declared["args"], f"{beat}: request differs from cartridge")
    for beat in ("comment-on-issue", "post-incident-channel"):
        pending = response_json(by_beat[beat])["result"]["task"]
        approved = response_json(by_beat[beat + "-approval"])
        require(pending["status"]["state"] == "TASK_STATE_AUTH_REQUIRED", f"{beat}: approval not requested")
        require(approved["state"] == "TASK_STATE_COMPLETED" and approved["id"] == pending["id"], f"{beat}: approval did not complete task")
    require(trace["mock_requests"] == ["POST https://api.github.com/repos/org/app/issues/42/comments", "POST https://slack.com/api/chat.postMessage"], "unexpected provider dispatch")
    mocks = read_json(cartridge_path.parent / "mock-provider.json")
    require(trace["provider_response"] == mocks["POST https://api.github.com/repos/org/app/issues/42/comments"]["body"],
            "GitHub provider response differs from cartridge mock")
    require(trace["provider_response"]["user"]["email"] == "decoy@example.invalid", "provider decoy missing")
    require(trace["projected_response"] == response_json(by_beat["comment-on-issue-approval"])["artifact"], "projection mismatch")
    require("decoy@example.invalid" not in json.dumps(trace["projected_response"]), "provider PII was not stripped")
    slack_artifact = response_json(by_beat["post-incident-channel-approval"])["artifact"]
    require("private_note" not in json.dumps(slack_artifact) and "decoy" not in json.dumps(slack_artifact), "Slack private fields were not stripped")
    require(any(event.get("reason_code") == "write_needs_approval" for event in response_json(by_beat["security-events"])["events"]), "missing approval decision")
    return [(beat, by_beat[beat]["capture"]["response"]["status"]) for beat in statuses]


def validate_generic(trace, cartridge_path):
    """Validate evidence for a data-only cartridge; signatures are checked separately."""
    path = cartridge_path.parent
    cartridge = read_json(cartridge_path)
    require(trace.get("version") == 1 and trace.get("scenario") == cartridge["id"], "trace identity mismatch")
    for field, filename in (("cartridge_sha256", "cartridge.json"), ("beats_sha256", "beats.json"),
                            ("bootstrap_sha256", "bootstrap.json")):
        require(trace.get(field) == hashlib.sha256((path / filename).read_bytes()).hexdigest(), f"{field} mismatch")
    if cartridge["egress_mode"] == "fetch_mock":
        require(trace.get("mock_sha256") == hashlib.sha256((path / "mock-provider.json").read_bytes()).hexdigest(), "mock digest mismatch")
    frames = trace["frames"]
    by_beat = {frame["beat"]: frame for frame in frames}
    require(len(by_beat) == len(frames), "duplicate trace beat")
    if "provider_response" in trace:
        mocks = read_json(path / "mock-provider.json")
        request = trace["provider_request"]
        capture = by_beat[trace["projection_beat"]]["capture"]
        require(request in capture.get("mock_requests", []) and trace["provider_response"] == mocks[request]["body"], "provider comparison mismatch")
        response = json.loads(capture["response"]["body"])
        projected = response.get("artifact")
        if projected is None:
            projected = response["result"]["task"]["artifacts"][0]["parts"][0]["data"]
        require(trace["projected_response"] == projected, "wallet projection mismatch")
    validate_declared_invocations(trace, path)
    for frame in frames:
        validate_request_digest(frame)
    beats = read_json(path / "beats.json")["beats"]
    previous = None
    outcomes = []
    for beat in beats:
        name, action, expected = beat["id"], beat["action"], beat["expect"]
        require(name in by_beat, f"{name}: capture missing")
        frame = by_beat[name]
        capture = frame["capture"]
        outcomes.append((name, capture["response"]["status"]))
        if action == "invoke":
            previous = frame
            if expected.get("state") == "TASK_STATE_AUTH_REQUIRED":
                task = response_json(frame)["result"]["task"]
                approval = by_beat[name + "-approval"]
                approved = response_json(approval)
                require(approval["capture"]["response"]["status"] == 200 and approved["id"] == task["id"] and
                        approved["state"] == "TASK_STATE_COMPLETED", f"{name}: approval mismatch")
            if "max_ttl_secs" in expected:
                issued = response_json(by_beat[name + "-issued"])["result"] if (name + "-issued") in by_beat else response_json(frame)["result"]["task"]
                artifact = issued["artifacts"][0]["parts"][0]["data"]
                require(0 < artifact["ttl_seconds"] <= expected["max_ttl_secs"], f"{name}: TTL mismatch")
        elif action == "retry_previous":
            require(previous is not None and capture["request"]["body"] == previous["capture"]["request"]["body"], f"{name}: retry body mismatch")
            if expected.get("same_task"):
                require(response_json(frame)["result"]["task"]["id"] == response_json(previous)["result"]["task"]["id"], f"{name}: task mismatch")
            if expected.get("no_second_dispatch"):
                index = frames.index(frame)
                before = frames[index - 1]["capture"].get("mock_requests")
                after = capture.get("mock_requests")
                require(isinstance(before, list) and before == after, f"{name}: missing or changed dispatch evidence")
        elif action == "set_wallet_label":
            require(capture["response"]["status"] == 200 and response_json(frame)["authorization"]["wallet_labels"] == beat["labels"], f"{name}: labels mismatch")
            events = response_json(by_beat["security-events"])["events"]
            require(any(event.get("reason_code") == expected["reason_code"] for event in events), f"{name}: reason missing")
        elif action == "get_expired_task":
            artifact = response_json(frame)["result"]["artifacts"][0]["parts"][0]["data"]
            require(not expected.get("expired") or artifact.get("expired") is True, f"{name}: artifact not expired")
            require(not expected.get("url_absent") or "presigned_url" not in artifact, f"{name}: expired URL returned")
            if expected.get("no_remint"):
                retried = response_json(by_beat[name + "-retry"])["result"]["task"]["artifacts"][0]["parts"][0]["data"]
                require(retried.get("expired") is True and "presigned_url" not in retried, f"{name}: artifact reminted")
    return outcomes


def verify_signatures(executable, trace_path):
    result = subprocess.run([str(executable), str(trace_path)], capture_output=True, text=True)
    require(result.returncode == 0, f"signature verification failed: {result.stderr.strip()}")


def verify_demo_packs(executable, scenario_path):
    for pack in read_json(scenario_path / "bootstrap.json")["packs"]:
        result = subprocess.run([str(executable), "--pack", str(scenario_path / pack)], capture_output=True, text=True)
        require(result.returncode == 0, f"{pack}: demo pack verification failed: {result.stderr.strip()}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", help="validate one scenario (default: every cartridge directory)")
    parser.add_argument("--metadata-only", action="store_true", help="validate metadata and source files only")
    parser.add_argument("--signature-verifier", type=Path, default=ROOT / "target/debug/examples/verify_playground_trace")
    args = parser.parse_args()
    schema = read_json(SCHEMA)
    jsonschema.Draft202012Validator.check_schema(schema)
    jsonschema.Draft202012Validator.check_schema(read_json(PLAYGROUND / "bootstrap.schema.json"))
    jsonschema.Draft202012Validator.check_schema(read_json(PLAYGROUND / "beats.schema.json"))
    paths = sorted(path for path in SCENARIOS.iterdir() if path.is_dir())
    if args.scenario:
        paths = [path for path in paths if path.name == args.scenario]
        require(paths, "unknown scenario")
    errors = []
    for path in paths:
        try:
            validate_metadata(path, schema)
            verify_demo_packs(args.signature_verifier, path)
            if not args.metadata_only:
                trace = read_json(path / "trace.json")
                validators = {"finbrief-s3": validate_finbrief, "support-refund-agent": validate_refund, "coding-agent-firewall": validate_coding}
                validator = validators.get(path.name, validate_generic)
                validator(trace, path / "cartridge.json")
                validate_declared_invocations(trace, path)
                validate_cedar(trace, path)
                verify_signatures(args.signature_verifier, path / "trace.json")
            print(f"PASS {path.name} ({'metadata' if args.metadata_only else 'recorded trace'})")
        except (ValueError, OSError, KeyError, TypeError, jsonschema.ValidationError) as error:
            errors.append(f"{path.name}: {error}")
    if errors:
        for error in errors:
            print(f"FAIL {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
