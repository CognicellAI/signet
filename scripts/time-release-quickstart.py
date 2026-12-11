"""Exercise the three shell blocks in a release guide against its public downloads."""
import contextlib
import json
import os
from pathlib import Path
import platform
import pty
import re
import secrets
import select
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


@contextlib.contextmanager
def wallet_command(command, env, password):
    pid, fd = pty.fork()
    if pid == 0:
        os.execve("/bin/sh", ["sh", "-ec", "exec " + command], env)
    try:
        prompt = b""
        deadline = time.monotonic() + 30
        while b"Wallet passphrase:" not in prompt:
            if time.monotonic() >= deadline:
                raise TimeoutError("Wallet passphrase prompt timed out")
            if select.select([fd], [], [], 1)[0]:
                chunk = os.read(fd, 4096)
                if not chunk:
                    raise RuntimeError("Exited before password prompt")
                prompt += chunk
        os.write(fd, password + b"\n")
        yield pid, fd
    finally:
        os.close(fd)
        try:
            os.kill(pid, signal.SIGTERM)
            os.waitpid(pid, 0)
        except (ProcessLookupError, ChildProcessError):
            pass


def discovery():
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            base = "http://127.0.0.1:8090/.well-known/"
            with urllib.request.urlopen(base + "agent-card.json", timeout=2) as card:
                assert json.load(card)["name"]
            with urllib.request.urlopen(base + "did.jsonl", timeout=2) as history:
                result = history.read()
            assert json.loads(result.splitlines()[-1])["state"]["id"].startswith("did:webvh:")
            return result
        except urllib.error.URLError:
            time.sleep(0.1)
    raise TimeoutError("Local Agent Card did not become available")


def main():
    download, init, serve = re.findall(r"^```sh\n(.*?)^```", Path(sys.argv[1]).read_text(), re.M | re.S)
    with tempfile.TemporaryDirectory() as directory:
        env = {**os.environ, "HOME": directory}
        password = secrets.token_urlsafe(32).encode()
        start = time.monotonic()
        subprocess.run(["/bin/sh", "-ec", download], cwd=directory, env=env, check=True)
        installed = time.monotonic()
        with wallet_command(init, env, password) as (pid, fd):
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                if select.select([fd], [], [], 1)[0]:
                    try:
                        if not os.read(fd, 4096):
                            break
                    except OSError:
                        break
            else:
                raise TimeoutError("Wallet initialization timed out")
            _, status = os.waitpid(pid, 0)
            assert os.waitstatus_to_exitcode(status) == 0
        with wallet_command(serve, env, password):
            original = discovery()
            ready = time.monotonic()
        with wallet_command(serve, env, password):
            assert discovery() == original
            end = time.monotonic()
    result = (f"{platform.system()} {platform.machine()}: verified install {installed-start:.2f}s; "
              f"first Agent Card {ready-start:.2f}s; restart with identical DID history {end-start:.2f}s.")
    print(result)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
            print(result, file=summary)


if __name__ == "__main__":
    main()
