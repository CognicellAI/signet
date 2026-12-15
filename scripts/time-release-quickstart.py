"""Test the RC guide in a fresh home, using a private file for unattended input."""
import json
import os
from pathlib import Path
import platform
import re
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


def discovery(process):
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("Wallet stopped before discovery")
        try:
            base = "http://127.0.0.1:8090/.well-known/"
            with client.open(base + "agent-card.json", timeout=2) as card:
                assert json.load(card)["name"]
            with client.open(base + "did.jsonl", timeout=2) as history:
                result = history.read()
            assert json.loads(result.splitlines()[-1])["state"]["id"].startswith("did:webvh:")
            return result
        except urllib.error.URLError:
            time.sleep(0.1)
    raise TimeoutError("Local Agent Card did not become available")


def run_wallet(command, env):
    with subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL) as process:
        try:
            return discovery(process)
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                raise


def main():
    guide = Path(sys.argv[1]).read_text()
    download, init, serve = re.findall(r"^```sh\n(.*?)^```", guide, re.M | re.S)
    if len(sys.argv) == 3:
        local = Path(sys.argv[2]).resolve().as_uri()
        download, count = re.subn(r"(?m)^  base=https://github.com/[^\n]+$", "  base=" + local, download)
        assert count == 1
    with tempfile.TemporaryDirectory() as directory:
        env = {**os.environ, "HOME": directory}
        private = Path(directory) / "passphrase"
        private.touch(mode=0o600)
        private.write_text(secrets.token_urlsafe(32))
        def wallet(command):
            return ["/bin/sh", "-ec", 'exec ' + command.strip() + ' --passphrase-file "$HOME/passphrase"']
        start = time.monotonic()
        subprocess.run(["/bin/sh", "-ec", download], cwd=directory, env=env, check=True, timeout=180)
        installed = time.monotonic()
        subprocess.run(wallet(init), env=env, check=True, timeout=45, stdout=subprocess.DEVNULL)
        original = run_wallet(wallet(serve), env)
        ready = time.monotonic()
        assert run_wallet(wallet(serve), env) == original
        end = time.monotonic()
    result = (f"{platform.system()} {platform.machine()} verified install in {installed-start:.2f}s, "
              f"first Agent Card in {ready-start:.2f}s, restart with identical DID history in {end-start:.2f}s total.")
    print(result)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
            print(result, file=summary)


if __name__ == "__main__":
    main()
