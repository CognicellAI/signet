"""10-minute external MCP signing wrapper for Signet (`did:webvh` + `Signet-Intent`).

Wraps any local or remote MCP HTTP client (or acts as a local HTTP proxy in front of a
Signet wallet's `/mcp` endpoint) so an outside agent operator ("Bob") can:
  1. Generate a `did:webvh` identity with `preRotation` enabled (`init`),
  2. Answer Alice's wallet enrollment challenge (`enroll-proof`), and
  3. Run a local loopback MCP proxy (`proxy`) that automatically signs every `tools/call`
     request with a fresh `Signet-Intent` Compact JWS header using `signet-core sign`,
     leaving `initialize` and `tools/list` untouched.

Zero external Python dependencies (standard library only).
"""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import urllib.error
import urllib.request


def run_cli(binary: str, signer_dir: str, passphrase_file: str, *args: str, stdin: str = "") -> str:
    cmd = [
        binary,
        "--dir",
        signer_dir,
        "--passphrase-file",
        passphrase_file,
        *args,
    ]
    return subprocess.check_output(cmd, input=stdin, text=True).strip()


def make_handler(
    binary: str,
    signer_dir: str,
    passphrase_file: str,
    upstream_mcp_url: str,
    wallet_did: str,
    grants_by_op: dict[str, str],
):
    HOP_BY_HOP = {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
        "signet-intent",
    }

    class SigningMcpProxy(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            # Redact headers and payloads from routine proxy logs.
            return

        def _forward(self, method: str):
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length) if length > 0 else b""
            forward_headers = {
                k: v for k, v in self.headers.items() if k.lower() not in HOP_BY_HOP
            }

            if method == "POST" and raw_body:
                try:
                    rpc = json.loads(raw_body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self.send_error(400, "Invalid JSON-RPC payload")
                    return
                if isinstance(rpc, dict) and rpc.get("method") == "tools/call":
                    params = rpc.get("params") or {}
                    tool_name = params.get("name", "")
                    tool_args = params.get("arguments") or {}
                    grant_id = grants_by_op.get(tool_name) or grants_by_op.get("*")
                    if not grant_id:
                        self.send_error(403, f"No grant configured for tool {tool_name}")
                        return
                    try:
                        signed = run_cli(
                            binary,
                            signer_dir,
                            passphrase_file,
                            "sign",
                            "--wallet",
                            wallet_did,
                            "--grant",
                            grant_id,
                            "--op",
                            tool_name,
                            stdin=json.dumps(tool_args),
                        )
                    except subprocess.CalledProcessError:
                        self.send_error(400, "Failed to sign tool arguments")
                        return
                    forward_headers["Signet-Intent"] = signed

            req = urllib.request.Request(
                upstream_mcp_url,
                data=raw_body if method == "POST" else None,
                headers=forward_headers,
                method=method,
            )
            try:
                with urllib.request.urlopen(req, timeout=35) as resp:
                    resp_body = resp.read()
                    self.send_response(resp.status)
                    for k, v in resp.headers.items():
                        if k.lower() not in {"transfer-encoding", "connection", "content-length"}:
                            self.send_header(k, v)
                    self.send_header("Content-Length", str(len(resp_body)))
                    self.end_headers()
                    self.wfile.write(resp_body)
            except urllib.error.HTTPError as err:
                err_body = err.read()
                self.send_response(err.code)
                self.send_header("Content-Length", str(len(err_body)))
                self.end_headers()
                self.wfile.write(err_body)

        def do_POST(self):
            self._forward("POST")

        def do_GET(self):
            self._forward("GET")

        def do_DELETE(self):
            self._forward("DELETE")

    return SigningMcpProxy


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default="target/release/signet-core")
    parser.add_argument("--dir", required=True, help="Agent signer directory (0700)")
    parser.add_argument("--passphrase-file", required=True, help="Owner-only passphrase file (0600)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Create a did:webvh agent identity with preRotation")
    p_init.add_argument("--address", required=True, help="Public HTTPS origin/path for did.jsonl")
    p_init.add_argument("--p256", action="store_true", help="Use ES256 (P-256) instead of Ed25519")

    p_enroll = sub.add_parser("enroll-proof", help="Sign Alice's enrollment challenge")
    p_enroll.add_argument("--wallet", required=True, help="Alice's wallet did:webvh")
    p_enroll.add_argument("--challenge", required=True, help="Challenge nonce from Alice's wallet")

    p_proxy = sub.add_parser("proxy", help="Run local loopback MCP proxy that auto-signs tools/call")
    p_proxy.add_argument("--listen", default="127.0.0.1:8095", help="Loopback host:port")
    p_proxy.add_argument("--upstream", required=True, help="Wallet MCP URL (e.g. https://wallet.example/mcp)")
    p_proxy.add_argument("--wallet", required=True, help="Wallet did:webvh")
    p_proxy.add_argument(
        "--grant",
        action="append",
        required=True,
        help="Mapping of 'op=grant_id' (or '*=grant_id' for single-grant testing)",
    )

    args = parser.parse_args()
    binary = str(Path(args.binary).resolve())
    signer_dir = str(Path(args.dir).resolve())
    pw_file = str(Path(args.passphrase_file).resolve())

    if args.cmd == "init":
        extra = ["--p256"] if args.p256 else []
        did = run_cli(binary, signer_dir, pw_file, "init", "--address", args.address, *extra)
        print(did)
    elif args.cmd == "enroll-proof":
        proof = run_cli(
            binary,
            signer_dir,
            pw_file,
            "enroll-proof",
            "--wallet",
            args.wallet,
            "--challenge",
            args.challenge,
        )
        print(proof)
    elif args.cmd == "proxy":
        host, port_str = args.listen.rsplit(":", 1)
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise SystemExit("MCP signing proxy must bind to loopback only")
        grants = {}
        for item in args.grant:
            op, gid = item.split("=", 1)
            grants[op.strip()] = gid.strip()
        handler = make_handler(binary, signer_dir, pw_file, args.upstream, args.wallet, grants)
        server = ThreadingHTTPServer((host, int(port_str)), handler)
        print(f"Signet MCP signing proxy listening on http://{host}:{port_str}/mcp", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
