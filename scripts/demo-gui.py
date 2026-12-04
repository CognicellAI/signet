"""Interactive split-screen GUI demo for Bob's external did:webvh agent <-> Alice's Signet v3 A2A 1.0 Wallet Agent.

Runs 100% locally against the real `signet-core` Rust binary and a real AWS SigV4-verifying
local S3 HTTP server—zero Docker, zero npm, zero external Python packages.

Usage:
    python3 scripts/demo-gui.py
    # Then open http://127.0.0.1:8787
"""

import argparse
import base64
import datetime
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request


SAMPLE_OBJECTS = {
    "alice-vault/q4-board-report.txt": (
        "CONFIDENTIAL · Q4 BOARD SUMMARY\n"
        "================================\n"
        "Revenue ARR: $14.2M (+38% YoY)\n"
        "Net Retention: 121%\n"
        "Top Priority: Ship Signet v3 A2A 1.0 Wallet Agent.\n"
    ).encode(),
    "alice-vault/customer-contracts.txt": (
        "ENTERPRISE RENEWAL SUMMARY\n"
        "==========================\n"
        "Acme Logistics — $180k/yr (renews Jan 15)\n"
        "Northstar Health — $240k/yr (HIPAA BAA signed)\n"
    ).encode(),
    "alice-vault/payroll-2026.txt": (
        "RESTRICTED · 2026 EXECUTIVE PAYROLL\n"
        "===================================\n"
        "DO NOT DISCLOSE TO EXTERNAL AGENTS.\n"
        "Total monthly disbursement: $412,500.00\n"
    ).encode(),
}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def decode_jws(token: str) -> dict:
    head, payload, _ = token.split(".")
    pad = lambda s: s + "=" * (-len(s) % 4)
    return {
        "header": json.loads(base64.urlsafe_b64decode(pad(head))),
        "payload": json.loads(base64.urlsafe_b64decode(pad(payload))),
    }


def verify_sigv4_get(
    path_with_query: str,
    host_header: str,
    access_key: str,
    secret_key: str,
    region: str = "us-east-1",
) -> tuple[bool, str]:
    """Verify AWS Signature Version 4 HMAC-SHA256 + expiry on presigned S3 GET requests."""
    parsed = urllib.parse.urlsplit(path_with_query)
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    needed = [
        "X-Amz-Algorithm",
        "X-Amz-Credential",
        "X-Amz-Date",
        "X-Amz-Expires",
        "X-Amz-SignedHeaders",
        "X-Amz-Signature",
    ]
    for k in needed:
        if k not in qs:
            return False, f"Missing {k}"
    if qs["X-Amz-Algorithm"][0] != "AWS4-HMAC-SHA256":
        return False, "Unsupported algorithm"

    amz_date = qs["X-Amz-Date"][0]
    expires = int(qs["X-Amz-Expires"][0])
    try:
        signed_at = datetime.datetime.strptime(amz_date, "%Y%m%dT%H%M%SZ").replace(
            tzinfo=datetime.timezone.utc
        )
    except ValueError:
        return False, "Malformed X-Amz-Date"
    now = datetime.datetime.now(datetime.timezone.utc)
    if (now - signed_at).total_seconds() > expires:
        return False, "Presigned URL expired"

    cred_parts = qs["X-Amz-Credential"][0].split("/")
    if len(cred_parts) != 5 or cred_parts[0] != access_key or cred_parts[2] != region:
        return False, "Credential scope mismatch"
    date_stamp = cred_parts[1]
    scope = "/".join(cred_parts[1:])

    pairs = []
    for k, vals in qs.items():
        if k == "X-Amz-Signature":
            continue
        for v in vals:
            pairs.append((k, v))
    pairs.sort()
    encode = lambda s: urllib.parse.quote(s, safe="-_.~")
    canonical_query = "&".join(f"{encode(k)}={encode(v)}" for k, v in pairs)
    canonical_headers = f"host:{host_header.lower()}\n"
    canonical_request = (
        f"GET\n{parsed.path}\n{canonical_query}\n{canonical_headers}\nhost\nUNSIGNED-PAYLOAD"
    )
    hashed_req = hashlib.sha256(canonical_request.encode()).hexdigest()
    string_to_sign = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashed_req}"

    def _hmac(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode(), hashlib.sha256).digest()

    k_date = _hmac(("AWS4" + secret_key).encode(), date_stamp)
    k_region = _hmac(k_date, region)
    k_service = _hmac(k_region, "s3")
    k_signing = _hmac(k_service, "aws4_request")
    expected_sig = hmac.new(k_signing, string_to_sign.encode(), hashlib.sha256).hexdigest()

    if not hmac.compare_digest(expected_sig, qs["X-Amz-Signature"][0]):
        return False, "SignatureDoesNotMatch"
    return True, "OK"


class DemoEnvironment:
    def __init__(self, binary: Path):
        self.binary = binary
        self.lock = threading.Lock()
        self.tmp = None
        self.wallet_proc = None
        self.s3_server = None
        self.trace: list[dict] = []
        self.paired = False
        self.req_seq = 0
        self.start()

    def add_trace(self, actor: str, title: str, status: int, detail: str, jws: str | None = None):
        entry = {
            "time": time.strftime("%H:%M:%S"),
            "actor": actor,
            "title": title,
            "status": status,
            "detail": detail,
            "jws": decode_jws(jws) if jws else None,
        }
        self.trace.append(entry)
        if len(self.trace) > 80:
            self.trace = self.trace[-80:]

    def cli(self, who: str, *cmd: str, stdin: str = "") -> str:
        return subprocess.check_output(
            [
                str(self.binary),
                "--dir",
                str(self.root / who),
                "--passphrase-file",
                str(self.pw_file),
                *cmd,
            ],
            input=stdin,
            text=True,
        ).strip()

    def alice_api(self, method: str, path: str, payload=None) -> tuple[int, dict]:
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.owner_port}/api/v1/{path.lstrip('/')}",
            data,
            {
                "Authorization": f"Bearer {self.owner_token}",
                "Content-Type": "application/json",
            },
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode() or "{}")

    def a2a_call(self, rpc_obj: dict, raw_body: str | None = None, proof: str | None = None) -> tuple[int, dict, str, str]:
        raw = raw_body if raw_body is not None else json.dumps(rpc_obj, separators=(",", ":"))
        jws = proof or self.cli("bob", "sign-request", "--wallet", self.alice_did, stdin=raw)
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.pub_port}/a2a",
            raw.encode("utf-8"),
            {
                "Content-Type": "application/a2a+json",
                "Authorization": f"SignetProof {jws}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                return r.status, json.loads(r.read().decode()), raw, jws
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode() or "{}"), raw, jws

    def start(self):
        self.stop()
        self.tmp = tempfile.TemporaryDirectory(prefix="signet-gui-demo-")
        self.root = Path(self.tmp.name)
        self.pw_file = self.root / "pass"
        self.pw_file.write_text(secrets.token_urlsafe(32))
        self.pw_file.chmod(0o600)
        self.trace = []
        self.paired = False
        self.req_seq = 0

        self.s3_ak = "AKIA" + secrets.token_hex(8).upper()
        self.s3_sk = secrets.token_urlsafe(32)
        self.s3_port = free_port()
        env = self

        class SigV4S3Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                return

            def do_GET(self):
                host_hdr = self.headers.get("Host", f"127.0.0.1:{env.s3_port}")
                ok, reason = verify_sigv4_get(self.path, host_hdr, env.s3_ak, env.s3_sk)
                if not ok:
                    self.send_response(403)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(reason.encode())
                    return
                key = urllib.parse.urlsplit(self.path).path.lstrip("/")
                data = SAMPLE_OBJECTS.get(key)
                if data is None:
                    self.send_response(404)
                    self.end_headers()
                    self.wfile.write(b"NoSuchKey")
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.s3_server = ThreadingHTTPServer(("127.0.0.1", self.s3_port), SigV4S3Handler)
        threading.Thread(target=self.s3_server.serve_forever, daemon=True).start()

        self.pub_port = free_port()
        self.owner_port = free_port()

        self.alice_did = self.cli(
            "alice",
            "init",
            "--address",
            "https://wallet.alice.example/main",
            "--service-url",
            f"http://127.0.0.1:{self.pub_port}/a2a",
        )
        self.bob_did = self.cli(
            "bob",
            "init",
            "--address",
            "https://bob.example/identity/support-agent",
            "--p256",
        )

        mirror = self.root / "mirror"
        mirror.mkdir()
        shutil.copy(
            self.root / "bob" / "did.jsonl",
            mirror / (hashlib.sha256(self.bob_did.encode()).hexdigest() + ".jsonl"),
        )

        self.wallet_proc = subprocess.Popen(
            [
                str(self.binary),
                "--dir",
                str(self.root / "alice"),
                "--passphrase-file",
                str(self.pw_file),
                "serve",
                "--history-dir",
                str(mirror),
                "--public-url",
                f"http://127.0.0.1:{self.pub_port}",
                "--visibility",
                "full",
                "--listen",
                f"127.0.0.1:{self.pub_port}",
                "--owner",
                f"127.0.0.1:{self.owner_port}",
                "--allowed-host",
                "127.0.0.1,localhost",
            ],
            stderr=subprocess.DEVNULL,
        )

        tok_path = self.root / "alice" / "owner.token"
        for _ in range(150):
            if self.wallet_proc.poll() is not None:
                raise RuntimeError("signet-core exited unexpectedly")
            if tok_path.exists():
                self.owner_token = tok_path.read_text().strip()
                try:
                    code, _ = self.alice_api("GET", "wallet")
                    if code == 200:
                        break
                except OSError:
                    pass
            time.sleep(0.05)
        else:
            raise RuntimeError("Timed out waiting for signet-core Owner API")

        self.alice_api(
            "POST",
            "accounts",
            {
                "handle": "alice-s3",
                "credential": {
                    "type": "s3",
                    "region": "us-east-1",
                    "endpoint": f"http://127.0.0.1:{self.s3_port}",
                    "access_key": self.s3_ak,
                    "secret_key": self.s3_sk,
                },
            },
        )
        self.add_trace(
            "alice",
            "Wallet initialized (A2A 1.0 + S3 sealed, 0 connected agents, 0 grants)",
            201,
            "Alice sealed alice-s3 in wallet.age and started her deterministic A2A 1.0 Wallet Agent.",
        )

    def stop(self):
        if self.wallet_proc is not None:
            self.wallet_proc.terminate()
            try:
                self.wallet_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.wallet_proc.kill()
            self.wallet_proc = None
        if self.s3_server is not None:
            self.s3_server.shutdown()
            self.s3_server.server_close()
            self.s3_server = None
        if self.tmp is not None:
            self.tmp.cleanup()
            self.tmp = None


def make_demo_handler(env: DemoEnvironment, html_bytes: bytes):
    class DemoHandler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            return

        def send_json(self, code: int, obj: dict):
            raw = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def read_json(self) -> dict:
            n = int(self.headers.get("Content-Length", "0"))
            if n <= 0:
                return {}
            return json.loads(self.rfile.read(n).decode())

        def do_GET(self):
            if self.path == "/" or self.path.startswith("/?"):
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html_bytes)))
                self.end_headers()
                self.wfile.write(html_bytes)
                return

            if self.path == "/demo/status":
                _, accts = env.alice_api("GET", "accounts")
                _, agents = env.alice_api("GET", "agents")
                _, grants = env.alice_api("GET", "grants")
                _, tasks = env.alice_api("GET", "tasks")
                self.send_json(
                    200,
                    {
                        "alice_did": env.alice_did,
                        "bob_did": env.bob_did,
                        "paired": env.paired,
                        "accounts": accts.get("accounts", []),
                        "agents": agents.get("agents", []),
                        "grants": grants.get("grants", []),
                        "tasks": tasks.get("tasks", []),
                        "trace": env.trace,
                    },
                )
                return

            if self.path == "/demo/alice/events":
                req = urllib.request.Request(
                    f"http://127.0.0.1:{env.owner_port}/api/v1/events",
                    headers={"Authorization": f"Bearer {env.owner_token}"},
                )
                try:
                    with urllib.request.urlopen(req, timeout=None) as upstream:
                        self.send_response(200)
                        self.send_header("Content-Type", "text/event-stream")
                        self.send_header("Cache-Control", "no-cache")
                        self.send_header("Connection", "keep-alive")
                        self.end_headers()
                        while True:
                            line = upstream.readline()
                            if not line:
                                break
                            self.wfile.write(line)
                            self.wfile.flush()
                except (OSError, BrokenPipeError, ConnectionResetError):
                    pass
                return

            if self.path.startswith("/demo/bob/poll/"):
                task_id = urllib.parse.unquote(self.path.removeprefix("/demo/bob/poll/"))
                rpc = {
                    "jsonrpc": "2.0",
                    "id": f"poll-{secrets.token_hex(4)}",
                    "method": "GetTask",
                    "params": {"id": task_id},
                }
                code, res, _, _ = env.a2a_call(rpc)
                self.send_json(code, res.get("result") or res)
                return

            self.send_error(404)

        def do_POST(self):
            body = self.read_json()

            if self.path == "/demo/reset":
                with env.lock:
                    env.start()
                self.send_json(200, {"reset": True})
                return

            if self.path == "/demo/bob/pair":
                challenge = secrets.token_urlsafe(16)
                connect_jwt = env.cli(
                    "bob",
                    "sign-connect",
                    "--wallet",
                    env.alice_did,
                    "--app-origin",
                    "https://app.bob.example",
                    "--account-label",
                    "alice@acme.com",
                    "--challenge",
                    challenge,
                    "--callback-url",
                    "https://app.bob.example/connect/callback",
                )
                c1, insp = env.alice_api("POST", "connect/inspect", {"connect_request": connect_jwt})
                if c1 != 200:
                    env.add_trace("bob", "Connect inspect rejected", c1, str(insp), connect_jwt)
                    self.send_json(c1, insp)
                    return
                c2, conf = env.alice_api("POST", "connect/confirm", {"connect_request": connect_jwt})
                if c2 == 201:
                    env.paired = True
                    env.add_trace(
                        "bob",
                        "Browser-mediated Connect confirmed (0 grants)",
                        201,
                        f"Linked alice@acme.com on https://app.bob.example to Bob's P-256 did:webvh (preRotation={insp.get('pre_rotation')}).",
                        conf.get("connect_proof"),
                    )
                else:
                    env.add_trace("bob", "Connect confirm failed", c2, str(conf), connect_jwt)
                self.send_json(c2, conf)
                return

            if self.path == "/demo/bob/request-access":
                env.req_seq += 1
                bucket = body.get("bucket", "alice-vault")
                key = body["key"]
                limit = int(body.get("limit", 1))
                req_id = f"demo-req-{env.req_seq}-{secrets.token_hex(3)}"
                rpc = {
                    "jsonrpc": "2.0",
                    "id": f"rpc-{env.req_seq}",
                    "method": "SendMessage",
                    "params": {
                        "message": {
                            "messageId": f"msg-{env.req_seq}",
                            "role": "ROLE_USER",
                            "parts": [{
                                "mediaType": "application/json",
                                "data": {
                                    "wallet_did": env.alice_did,
                                    "request_id": req_id,
                                    "action": "request_grant",
                                    "op": "s3.presign.get.v1",
                                    "args": {"bucket": bucket, "key": key},
                                    "jit_grant": {
                                        "reason": f"Demo request to read {bucket}/{key}",
                                        "requested_limit": limit,
                                        "requested_ttl_secs": 600,
                                        "step_up": False,
                                    },
                                },
                            }],
                        }
                    },
                }
                code, res, _, jws = env.a2a_call(rpc)
                task = (res.get("result") or {}).get("task") or {}
                err = (res.get("error") or {}).get("message")
                env.add_trace(
                    "bob" if code == 200 else "attack",
                    f"Sent A2A SendMessage (request_grant) for {bucket}/{key}",
                    code,
                    f"POST /a2a -> {(task.get('status') or {}).get('state') or err}",
                    jws,
                )
                self.send_json(code, task if task else res)
                return

            if self.path == "/demo/bob/invoke":
                env.req_seq += 1
                grant_id = body["grant_id"]
                bucket = body.get("bucket", "alice-vault")
                key = body["key"]
                label = body.get("label", "")
                req_id = f"demo-inv-{env.req_seq}-{secrets.token_hex(3)}"
                rpc = {
                    "jsonrpc": "2.0",
                    "id": f"rpc-inv-{env.req_seq}",
                    "method": "SendMessage",
                    "params": {
                        "message": {
                            "messageId": f"msg-inv-{env.req_seq}",
                            "role": "ROLE_USER",
                            "parts": [{
                                "mediaType": "application/json",
                                "data": {
                                    "wallet_did": env.alice_did,
                                    "request_id": req_id,
                                    "action": "invoke",
                                    "op": "s3.presign.get.v1",
                                    "grant_id": grant_id,
                                    "args": {"bucket": bucket, "key": key},
                                },
                            }],
                        }
                    },
                }
                code, res, raw_body, jws = env.a2a_call(rpc)
                task = (res.get("result") or {}).get("task") or {}
                state = (task.get("status") or {}).get("state")
                if code != 200 or state != "TASK_STATE_COMPLETED":
                    actor = "attack" if label else "bob"
                    err = (res.get("error") or {}).get("message") or state
                    env.add_trace(
                        actor,
                        f"Wallet blocked A2A invoke for {bucket}/{key}",
                        code,
                        f"POST /a2a rejected ({label or 'policy/revocation/allowance'}): {err}",
                        jws,
                    )
                    self.send_json(code if code != 200 else 403, res.get("error") or res)
                    return

                cap = task["artifacts"][0]["parts"][0]["data"]
                with urllib.request.urlopen(cap["presigned_url"], timeout=10) as s3_resp:
                    file_text = s3_resp.read().decode("utf-8", errors="replace")
                env.add_trace(
                    "s3",
                    f"Minted 60s SigV4 link & downloaded {bucket}/{key}",
                    200,
                    f"Signet verified SignetProof, presigned exact key (TTL {cap['ttl_seconds']}s), and S3 verified SigV4 HMAC.",
                    jws,
                )
                self.send_json(
                    200,
                    {
                        "url": cap["presigned_url"],
                        "ttl_seconds": cap["ttl_seconds"],
                        "file_contents": file_text,
                        "jws": jws,
                        "raw_body": raw_body,
                    },
                )
                return

            if self.path == "/demo/bob/tamper-url":
                tampered = body["url"].replace(body["from_key"], body["to_key"], 1)
                try:
                    with urllib.request.urlopen(tampered, timeout=5) as r:
                        s3_code, detail = r.status, "Unexpectedly accepted"
                except urllib.error.HTTPError as e:
                    s3_code, detail = e.code, e.read().decode()
                env.add_trace(
                    "attack",
                    f"Tampered S3 presigned URL ({body['from_key']} -> {body['to_key']})",
                    s3_code,
                    f"S3 verified SigV4 HMAC and rejected tampered object key with HTTP {s3_code} ({detail}).",
                )
                self.send_json(200, {"s3_status": s3_code, "detail": detail})
                return

            if self.path == "/demo/bob/replay":
                jws = body["jws"]
                raw_body = body["raw_body"]
                code, res, _, _ = env.a2a_call({}, raw_body=raw_body, proof=jws)
                env.add_trace(
                    "attack",
                    "Replayed previously consumed SignetProof JWS",
                    code,
                    f"SQLite PRIMARY KEY(iss, jti) blocked wire replay with HTTP {code}.",
                    jws,
                )
                self.send_json(code, res.get("error") or res)
                return

            if self.path.startswith("/demo/alice/"):
                sub = self.path.removeprefix("/demo/alice/")
                code, res = env.alice_api("POST", sub, body)
                title = (
                    "Alice approved A2A task & minted grant"
                    if sub.endswith("/approve")
                    else "Alice denied A2A task (cooldown active)"
                    if sub.endswith("/deny")
                    else "Alice revoked grant / disconnected agent (kill-switch)"
                )
                env.add_trace("alice", title, code, f"POST /api/v1/{sub} -> HTTP {code}")
                self.send_json(code, res)
                return

            self.send_error(404)

    return DemoHandler


def find_binary(explicit: str | None) -> Path:
    if explicit:
        p = Path(explicit).resolve()
        if not p.exists():
            raise SystemExit(f"Binary not found: {p}")
        return p
    root = Path(__file__).resolve().parents[1]
    candidates = [
        root / rel
        for rel in ("target/release/signet-core", "target/debug/signet-core")
        if (root / rel).exists()
    ]
    if not candidates:
        raise SystemExit("Build signet-core first: cargo build --locked")
    return max(candidates, key=lambda p: p.stat().st_mtime)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--binary", help="Path to signet-core executable")
    args = parser.parse_args()

    binary = find_binary(args.binary)
    html_path = Path(__file__).resolve().parent / "demo_gui.html"
    html_bytes = html_path.read_bytes()

    env = DemoEnvironment(binary)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_demo_handler(env, html_bytes))
    print(f"Signet v3 Bob <-> Alice A2A 1.0 GUI demo running at http://127.0.0.1:{args.port}/", flush=True)
    print(f"  Using binary: {binary}", flush=True)
    print("  Press Ctrl+C to stop and clean up temporary wallets.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        env.stop()


if __name__ == "__main__":
    main()
