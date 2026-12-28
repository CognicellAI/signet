"""Start a disposable FinBrief demo. Run with --help for live and offline modes."""
import argparse
import hashlib
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

from protocol import api, fetch, nonce

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
PEOPLE = {"alice": ("Alice · Acme Corp", "alice@acme.com", "acme-close", "Receivables", -18400),
          "carol": ("Carol · Beta Corp", "carol@beta.com", "beta-close", "Inventory", 7300)}


def save(path, value):
    path.write_text(json.dumps(value) if not isinstance(value, str) else value)
    path.chmod(0o600)
    return str(path)


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_url(url, proc, token=None):
    for _ in range(150):
        if proc.poll() is not None:
            raise RuntimeError("demo process exited on startup")
        try:
            fetch(url, headers={"Authorization": "Bearer " + token} if token else {})
            return
        except OSError:
            time.sleep(.1)
    raise TimeoutError("demo service did not start")


class Demo:
    def __init__(self, args, state):
        self.state = state
        self.args = args
        self.children = []
        self.binary = str(Path(args.binary).resolve())
        self.live = json.loads(Path(args.live_config).read_text()) if args.live_config else {}
        self.overview = f"http://127.0.0.1:{getattr(args, 'overview_port', 8787)}"
        self.app = f"http://127.0.0.1:{args.port}"
        self.ui = f"http://localhost:{args.wallet_port}"

    def spawn(self, *args, wallet_telemetry=False):
        allowed = {"PATH", "HOME", "TMPDIR", "LANG", "SSL_CERT_FILE"}
        if wallet_telemetry:
            allowed.update({
                "OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
                "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
                "OTEL_EXPORTER_OTLP_HEADERS", "OTEL_SERVICE_NAME",
                "OTEL_RESOURCE_ATTRIBUTES", "SIGNET_LOG", "SIGNET_AUDIT_CHECKPOINTS",
            })
        proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, cwd=HERE,
                                env={k: v for k, v in os.environ.items() if k in allowed})
        self.children.append(proc)
        return proc

    def cli(self, directory, password, *args):
        return subprocess.check_output([self.binary, "--dir", str(directory), "--passphrase-file",
                                       password, *args], text=True).strip()

    def start(self):
        # Detect an existing listener before creating wallets or launching any services.
        ov_port = getattr(self.args, "overview_port", 8787)
        for number in (ov_port, self.args.port, self.args.wallet_port):
            with socket.socket() as probe:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                probe.bind(("127.0.0.1", number))
                probe.listen(1)
        labels = {k: v[0] for k, v in PEOPLE.items()}
        passwords = lambda names: {k: secrets.token_urlsafe(12) for k in names}
        app = {"role": "app", "origin": self.app, "wallet_ui": self.ui, "accounts": {},
               "labels": {**labels, "ops": "Scheduler operator"}, "database": str(self.state / "jobs.sqlite"),
               "binary": self.binary, "passwords": passwords([*PEOPLE, "ops"]), "week_seconds": self.args.week_seconds}
        ui = {"role": "wallet", "origin": self.ui, "app_origin": self.app, "accounts": {},
              "labels": labels, "passwords": passwords(PEOPLE)}
        mirror = self.state / "history"
        mirror.mkdir()
        if self.live:
            did = self.live["agent_did"]
            history = Path(self.live["agent_history_file"])
            app["signer"] = self.live["signer"]
            app["peer_agent"] = self.live["peer_agent"]
        else:
            directory = self.state / "agent"
            password = save(self.state / "agent.pass", nonce())
            did = self.cli(directory, password, "wallet", "create", "--address", "https://bob.example/finbrief")
            history = directory / "did.jsonl"
            app["mock_signer"] = {"dir": str(directory), "pass": password}
        app["agent_did"] = ui["agent_did"] = did
        shutil.copyfile(history, mirror / (hashlib.sha256(did.encode()).hexdigest() + ".jsonl"))
        storage = {"port": port(), "objects": {}}
        external = self.live.get("storage", {})
        for name, (_, email, bucket, category, variance) in PEOPLE.items():
            fixture = {"access_key": "AKIA" + secrets.token_hex(8).upper(), "secret_key": nonce()}
            week1 = f"account,variance_usd\n{category},{variance}\nFreight,230\n"
            if name == "alice":
                week2 = f"account,variance_usd\n{category},{variance}\nDuplicate_Invoice_4081,24200\nFreight,230\n"
                week3 = f"account,variance_usd\n{category},{variance}\nDuplicate_Invoice_4081,24200\nPayroll_Adjustment,-31500\nFreight,230\n"
            else:
                week2 = f"account,variance_usd\n{category},{variance}\nShipping_Credit,-9600\nFreight,230\n"
                week3 = f"account,variance_usd\n{category},{variance}\nShipping_Credit,-9600\nHardware_Writeoff,-12100\nFreight,230\n"
            storage["objects"]["/" + bucket + "/weekly-close.csv"] = {
                **fixture,
                "csv": week1,
                "versions": [week1, week2, week3],
            }
            s3 = {"type": "sigv4", "provider": "s3", "service": "s3", "region": "us-east-1", "endpoint": f"http://127.0.0.1:{storage['port']}", **fixture}
            if external:
                settings = external[name]
                bucket = settings["bucket"]
                s3 = json.loads(Path(settings["credential_file"]).read_text())
            peer = self.live.get("wallets", {}).get(name)
            public_port = int(peer["listen_port"]) if peer else port()
            owner_port = port()
            local_base = f"http://127.0.0.1:{public_port}"
            base = peer["public_url"].rstrip("/") if peer else local_base
            if peer:
                parsed = urlsplit(base)
                if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
                    raise ValueError("Hosted wallet requires an HTTPS public URL")

            owner = f"http://127.0.0.1:{owner_port}"
            directory = self.state / name
            password = save(self.state / (name + ".pass"), nonce())
            wallet = self.cli(directory, password, "wallet", "create", "--address", base if peer else f"https://{name}.example/wallet",
                              "--service-url", base + "/a2a")
            self.cli(directory, password, "pack", "add", str(Path(__file__).resolve().parents[2] / "tests/fixtures/packs/s3"), "--allow-unsigned")
            proc = self.spawn(self.binary, "--dir", str(directory), "--passphrase-file", password, "wallet", "start",
                "--listen", f"127.0.0.1:{public_port}", "--owner", f"127.0.0.1:{owner_port}",
                "--public-url", base, "--history-dir", str(mirror), wallet_telemetry=True)
            token_file = directory / "owner.token"
            for _ in range(150):
                if token_file.exists() or proc.poll() is not None:
                    break
                time.sleep(.1)
            token = token_file.read_text().strip()
            wait_url(owner + "/api/v1/wallet", proc, token)
            handle = name + "-close"
            api(owner + "/api/v1/accounts", {"handle": handle, "credential": s3}, token)
            object_url = s3["endpoint"].rstrip("/") + "/" + bucket + "/weekly-close.csv"
            app["accounts"][name] = {"public": base, "did": wallet, "bucket": bucket, "email": email,
                                    "object_url": object_url, "account_id": nonce()}
            ui["accounts"][name] = {"owner": owner, "token_file": str(token_file), "bucket": bucket, "handle": handle}
        if not external:
            self.spawn(sys.executable, "storage.py", save(self.state / "storage.json", storage))
        for role, config in (("wallet", ui), ("app", app)):
            proc = self.spawn(sys.executable, "web.py", save(self.state / (role + ".json"), config))
            wait_url(config["origin"], proc)
        self.logins = {"app": app["passwords"], "wallet": ui["passwords"]}
        mode_label = f"{'delegated signer' if self.live else 'local signer'} · {'remote peer agent' if 'peer_agent' in app else 'deterministic analyzer'}"
        ov_cfg = {
            "origin": self.overview,
            "app_origin": self.app,
            "wallet_ui": self.ui,
            "agent_did": did,
            "week_seconds": self.args.week_seconds,
            "mode_label": mode_label,
            "logins": self.logins,
        }
        ov_proc = self.spawn(sys.executable, "overview.py", save(self.state / "overview.json", ov_cfg))
        wait_url(self.overview, ov_proc)
        print(f"Demo Overview  {self.overview}\nFinBrief       {self.app}\nSignet Wallet  {self.ui}", flush=True)
        print("Agent:", did, "·", mode_label, flush=True)
        login_file = save(self.state / "logins.json", self.logins)
        print("Demo passwords (private file):", login_file, flush=True)

    def close(self):
        for proc in reversed(self.children):
            proc.terminate()
        for proc in self.children:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--live-config", help="private JSON for a delegated HTTP signer and remote A2A peer agent")
    mode.add_argument("--mock-agent", action="store_true", help="local DID signer and deterministic analyzer")
    parser.add_argument("--binary", default=REPO / "target/debug/signet")
    parser.add_argument("--overview-port", type=int, default=8787)
    parser.add_argument("--port", type=int, default=8788)
    parser.add_argument("--wallet-port", type=int, default=8789)
    parser.add_argument("--week-seconds", type=int, default=60, help="demo week in seconds (604800 for real weeks)")
    args = parser.parse_args()
    if args.week_seconds < 1 or len({args.overview_port, args.port, args.wallet_port}) != 3:
        parser.error("choose distinct ports and a positive interval")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="finbrief-") as root:
        demo = Demo(args, Path(root))
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        try:
            demo.start()
            while all(child.poll() is None for child in demo.children):
                time.sleep(1)
            raise SystemExit("demo service stopped")
        except KeyboardInterrupt:
            pass
        finally:
            demo.close()


if __name__ == "__main__":
    main()
