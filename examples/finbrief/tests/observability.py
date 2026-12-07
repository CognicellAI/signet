"""Run FinBrief browser acceptance with a loopback OTLP receiver."""
import argparse
import base64
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

EXAMPLE = Path(__file__).resolve().parents[1]
ENVELOPES = {"/v1/traces": "resourceSpans", "/v1/logs": "resourceLogs", "/v1/metrics": "resourceMetrics"}


def check_telemetry_text(text, secrets):
    assert all(secret not in text for secret in secrets), "Fixture credential or signed link leaked"
    assert "X-Amz-Signature" not in text, "Signed link leaked"
    for token in re.findall(r"eyJ[\w-]+\.eyJ[\w-]+\.[\w-]+", text):
        header, body, _ = token.split(".")
        unpack = lambda part: json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        assert unpack(header)["typ"] == "signet-audit-checkpoint+jwt", "Authorization proof leaked"
        claims = unpack(body)
        assert set(claims) == {"iss", "wallet_scid", "instance_id", "checkpoint_seq", "seq_start", "seq_end",
                               "event_count", "batch_sha256", "prev_checkpoint_sha256", "iat"}
        assert all(secret not in json.dumps(claims) for secret in secrets)


def verify_owner_surfaces(fixture, story):
    config = json.loads((fixture / "wallet.json").read_text())
    alice = config["accounts"]["alice"]
    base = alice["owner"] + "/api/v1/"
    token = Path(alice["token_file"]).read_text().strip()
    trace_id = "0123456789abcdef0123456789abcdef"
    headers = {"Authorization": "Bearer " + token,
               "traceparent": f"00-{trace_id}-0123456789abcdef-01"}

    query = urlencode({"agent_did": config["agent_did"], "category": "task", "limit": 50})
    with urlopen(Request(base + "events/recent?" + query, headers=headers), timeout=3) as response:
        assert response.headers["traceparent"].split("-")[1] == trace_id
        events = json.load(response)["events"]
    assert events and all(event["category"] == "task" and event["agent_did"] == config["agent_did"]
                          for event in events)
    completion = next(event for event in story if event["event"] == "task.completed")
    assert any(event["trace_id"] == completion["traceId"] and event["span_id"] == completion["spanId"]
               for event in events)
    with urlopen(Request(base + "metrics", headers=headers), timeout=3) as response:
        assert response.headers.get_content_type() == "text/plain"
        metrics = response.read().decode()
    for line in ("# TYPE signet_a2a_requests_total counter",
                 "# TYPE signet_request_duration_ms histogram", 'le="+Inf"'):
        assert line in metrics, f"Missing metric marker {line}"
    for path in ("events/recent", "metrics"):
        try:
            urlopen(base + path, timeout=3).close()
        except HTTPError as error:
            assert error.code == 401
        else:
            raise AssertionError(f"Unauthenticated access to {path}")


def capture(binary, live_config, setup, week_seconds):
    records = []
    lock = threading.Lock()

    class Receiver(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            with lock:
                records.append((self.path, payload))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b"{}")

    with ThreadingHTTPServer(("127.0.0.1", 0), Receiver) as receiver, tempfile.TemporaryDirectory() as tmp:
        threading.Thread(target=receiver.serve_forever, daemon=True).start()
        sockets = [socket.socket() for _ in range(3)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        overview, app, wallet = (sock.getsockname()[1] for sock in sockets)
        for sock in sockets:
            sock.close()
        capture_path = Path(tmp) / "story.json"
        console = Path(tmp) / "console"
        env = {key: value for key, value in os.environ.items() if not key.startswith("OTEL_")}
        env.update(OTEL_EXPORTER_OTLP_ENDPOINT=f"http://127.0.0.1:{receiver.server_port}", SIGNET_LOG="json")
        mode = ["--live-config", live_config] if live_config else ["--mock-agent"]
        with console.open("w") as log:
            demo = subprocess.Popen([
                sys.executable, "-u", str(EXAMPLE / "run.py"), *mode, "--binary", binary,
                "--week-seconds", str(week_seconds), "--overview-port", str(overview),
                "--port", str(app), "--wallet-port", str(wallet),
            ], env=env, stdout=log, stderr=log)
        try:
            for _ in range(120):
                found = re.search(r"Demo passwords \(private file\): (.+)", console.read_text())
                if found:
                    break
                assert demo.poll() is None, "FinBrief exited during startup"
                time.sleep(.25)
            assert found, "FinBrief startup timed out"
            fixture = Path(found[1]).parent
            if setup:
                subprocess.run([setup, str(fixture)], check=True, timeout=60)
            subprocess.run([
                "node", str(EXAMPLE / "tests/acceptance.cjs"), found[1],
                f"http://127.0.0.1:{app}", f"http://localhost:{wallet}",
            ], env={**env, "FINBRIEF_STORY_OUTPUT": str(capture_path)}, check=True, timeout=360)
            story = json.loads(capture_path.read_text())
            verify_owner_surfaces(fixture, story)
            secrets = []
            for account in ("alice", "carol"):
                secrets.append((fixture / account / "owner.token").read_text().strip())
            storage_file = fixture / "storage.json"
            if storage_file.exists():
                for obj in json.loads(storage_file.read_text())["objects"].values():
                    secrets.extend([obj["access_key"], obj["secret_key"]])
            if live_config:
                config = json.loads(Path(live_config).read_text())
                for service in ("signer", "peer_agent"):
                    settings = config[service]
                    for key in ("client_secret_file", "bearer_file"):
                        if key in settings:
                            secrets.append(Path(settings[key]).read_text().strip())
            for account in ("alice", "carol"):
                with sqlite3.connect(f"file:{fixture / account / 'policy.sqlite'}?mode=ro", uri=True) as db:
                    for (artifact,) in db.execute("SELECT artifact_json FROM tasks WHERE artifact_json IS NOT NULL"):
                        link = json.loads(artifact).get("presigned_url")
                        if link:
                            secrets.append(link)
            assert all(secrets)
            time.sleep(1)
            with lock:
                snapshot = list(records)
            assert set(path for path, _ in snapshot) == ENVELOPES.keys()
            assert all(ENVELOPES[path] in payload for path, payload in snapshot)
            spans = set()
            logs = set()
            for path, payload in snapshot:
                for resource in payload[ENVELOPES[path]]:
                    if path == "/v1/traces":
                        spans.update((span["traceId"], span["spanId"])
                                     for scope in resource["scopeSpans"] for span in scope["spans"])
                    if path == "/v1/logs":
                        logs.update((item["body"]["stringValue"], item["traceId"], item["spanId"])
                                    for scope in resource["scopeLogs"] for item in scope["logRecords"])
            for event in story:
                pair = (event["traceId"], event["spanId"])
                assert pair in spans, f"Missing span for {event['event']}"
                assert (event["event"], *pair) in logs, f"Missing log for {event['event']}"
            for event in (*[json.dumps(payload) for _, payload in snapshot], console.read_text()):
                check_telemetry_text(event, secrets)
            print(f"Matched {len(story)} Alice timeline events to collector logs and spans")
        finally:
            demo.terminate()
            demo.wait(timeout=15)
            receiver.shutdown()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda path: str(Path(path).resolve()))
    parser.add_argument("--live-config", type=lambda path: str(Path(path).resolve()))
    parser.add_argument("--setup", help="Executable that authorizes the disposable wallets before browser testing")
    parser.add_argument("--week-seconds", type=int)
    args = parser.parse_args()
    capture(args.binary, args.live_config, args.setup, args.week_seconds or (55 if args.live_config else 20))
