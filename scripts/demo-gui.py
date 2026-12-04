"""Interactive split-screen GUI demo for Bob's external did:webvh agent <-> Alice's Signet wallet (S3 file retrieval).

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
import os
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
        "Top Priority: Ship Signet cross-org delegation pilot.\n"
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
    """Actually verify AWS Signature Version 4 HMAC-SHA256 + expiry on presigned S3 GET requests."""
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

    # Rebuild canonical query excluding X-Amz-Signature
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

    def pub_api(self, method: str, path: str, headers: dict, payload=None) -> tuple[int, dict]:
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.pub_port}/{path.lstrip('/')}",
            data,
            {"Content-Type": "application/json", **headers},
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                return r.status, json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode() or "{}")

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

        self.alice_did = self.cli("alice", "init", "--address", "https://wallet.alice.example/main")
        self.bob_did = self.cli("bob", "init", "--address", "https://bob.example/support-agent", "--p256")

        mirror = self.root / "mirror"
        mirror.mkdir()
        shutil.copy(
            self.root / "bob" / "did.jsonl",
            mirror / (hashlib.sha256(self.bob_did.encode()).hexdigest() + ".jsonl"),
        )

        self.pub_port = free_port()
        self.owner_port = free_port()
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

        # Pre-connect Alice's S3 account and Bob's revocable host connection (0 grants!)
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
        _, host_res = self.alice_api("POST", "hosts", {"label": "Bob’s Agent Host"})
        self.host_id = host_res["id"]
        self.host_token = host_res["token"]
        self.add_trace(
            "alice",
            "Wallet initialized (S3 sealed, Host connected, 0 grants)",
            201,
            f"Alice connected alice-s3 and issued revocable host_id={self.host_id}. Bob holds zero AWS keys.",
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
                _, hosts = env.alice_api("GET", "hosts")
                _, reqs = env.alice_api("GET", "access-requests")
                _, grants = env.alice_api("GET", "grants")
                _, attempts = env.alice_api("GET", "attempts")
                self.send_json(
                    200,
                    {
                        "alice_did": env.alice_did,
                        "bob_did": env.bob_did,
                        "paired": env.paired,
                        "accounts": accts.get("accounts", []),
                        "hosts": hosts.get("hosts", []),
                        "access_requests": reqs.get("access_requests", []),
                        "grants": grants.get("grants", []),
                        "attempts": attempts.get("attempts", []),
                        "trace": env.trace,
                    },
                )
                return

            if self.path == "/demo/alice/events":
                # Stream real SSE directly from signet-core's loopback /api/v1/events!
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
                req_id = urllib.parse.unquote(self.path.removeprefix("/demo/bob/poll/"))
                code, body = env.pub_api(
                    "GET",
                    f"v1/access-requests/{req_id}",
                    {"Authorization": f"Bearer {env.host_token}"},
                )
                self.send_json(code, body)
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
                code, ch = env.pub_api(
                    "POST",
                    "v1/hosts/challenges",
                    {"Authorization": f"Bearer {env.host_token}"},
                    {"did": env.bob_did},
                )
                if code != 201:
                    env.add_trace("bob", "Pairing challenge rejected", code, str(ch))
                    self.send_json(code, ch)
                    return
                proof = env.cli(
                    "bob",
                    "enroll-proof",
                    "--wallet",
                    env.alice_did,
                    "--challenge",
                    ch["challenge"],
                )
                code2, enrolled = env.pub_api(
                    "POST",
                    "v1/hosts/enroll",
                    {"Authorization": f"Bearer {env.host_token}"},
                    {"proof": proof},
                )
                if code2 == 201:
                    env.paired = True
                    env.add_trace(
                        "bob",
                        "Auto-paired Bob’s P-256 did:webvh (0 grants)",
                        201,
                        f"POST /v1/hosts/enroll verified ES256 signature & pinned did:webvh (preRotation={enrolled.get('pre_rotation')}).",
                        proof,
                    )
                else:
                    env.add_trace("bob", "Enrollment failed", code2, str(enrolled), proof)
                self.send_json(code2, enrolled)
                return

            if self.path == "/demo/bob/request-access":
                env.req_seq += 1
                bucket = body.get("bucket", "alice-vault")
                key = body["key"]
                limit = int(body.get("limit", 1))
                req_id = f"demo-task-{env.req_seq}-{secrets.token_hex(3)}"
                target = {"bucket": bucket, "key": key}
                proof = env.cli(
                    "bob",
                    "sign-access-request",
                    "--wallet",
                    env.alice_did,
                    "--host-id",
                    env.host_id,
                    "--request-id",
                    req_id,
                    "--op",
                    "s3.object.get.v1",
                    "--limit",
                    str(limit),
                    "--expires-in",
                    "600",
                    stdin=json.dumps(target),
                )
                code, res = env.pub_api(
                    "POST",
                    "v1/access-requests",
                    {"Authorization": f"Bearer {env.host_token}"},
                    {"proof": proof},
                )
                env.add_trace(
                    "bob" if code in (200, 202) else "attack",
                    f"Submitted JIT access request for {bucket}/{key}",
                    code,
                    f"POST /v1/access-requests (limit={limit}) -> {res.get('status') or res.get('error')}",
                    proof,
                )
                self.send_json(code, res)
                return

            if self.path == "/demo/bob/invoke":
                grant_id = body["grant_id"]
                bucket = body.get("bucket", "alice-vault")
                key = body["key"]
                label = body.get("label", "")
                args = {"bucket": bucket, "key": key}
                jws = env.cli(
                    "bob",
                    "sign",
                    "--wallet",
                    env.alice_did,
                    "--grant",
                    grant_id,
                    "--op",
                    "s3.object.get.v1",
                    stdin=json.dumps(args),
                )
                code, res = env.pub_api(
                    "POST",
                    "v1/invoke",
                    {"Signet-Intent": jws},
                    {"op": "s3.object.get.v1", "args": args},
                )
                if code != 200:
                    actor = "attack" if label else "bob"
                    env.add_trace(
                        actor,
                        f"Wallet blocked invocation for {bucket}/{key}",
                        code,
                        f"POST /v1/invoke rejected ({label or 'policy/revocation/allowance'}): {res.get('error')}",
                        jws,
                    )
                    self.send_json(code, res)
                    return

                cap = res["result"]
                with urllib.request.urlopen(cap["url"], timeout=10) as s3_resp:
                    file_text = s3_resp.read().decode("utf-8", errors="replace")
                env.add_trace(
                    "s3",
                    f"Minted 60s SigV4 link & downloaded {bucket}/{key}",
                    200,
                    f"Signet verified Signet-Intent, presigned exact key (TTL {cap['ttl_seconds']}s), scrubbed URL from SQLite, and S3 verified SigV4 HMAC.",
                    jws,
                )
                self.send_json(
                    200,
                    {
                        "url": cap["url"],
                        "ttl_seconds": cap["ttl_seconds"],
                        "file_contents": file_text,
                        "jws": jws,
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
                    f"Tampered S3 presigned URL ({body['from_key']} → {body['to_key']})",
                    s3_code,
                    f"S3 verified SigV4 HMAC and rejected tampered object key with HTTP {s3_code} ({detail}).",
                )
                self.send_json(200, {"s3_status": s3_code, "detail": detail})
                return

            if self.path == "/demo/bob/replay":
                jws = body["jws"]
                args = {"bucket": body.get("bucket", "alice-vault"), "key": body["key"]}
                code, res = env.pub_api(
                    "POST",
                    "v1/invoke",
                    {"Signet-Intent": jws},
                    {"op": "s3.object.get.v1", "args": args},
                )
                env.add_trace(
                    "attack",
                    "Replayed previously consumed Signet-Intent JWS",
                    code,
                    f"SQLite UNIQUE(agent, jti) blocked replay with HTTP {code}.",
                    jws,
                )
                self.send_json(code, res)
                return

            if self.path.startswith("/demo/alice/"):
                sub = self.path.removeprefix("/demo/alice/")
                code, res = env.alice_api("POST", sub, body)
                title = (
                    "Alice approved access request & minted grant"
                    if sub.endswith("/approve")
                    else "Alice denied access request (cooldown active)"
                    if sub.endswith("/deny")
                    else "Alice revoked grant / host (kill-switch)"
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
    print(f"Signet Bob <-> Alice S3 GUI demo running at http://127.0.0.1:{args.port}/", flush=True)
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
