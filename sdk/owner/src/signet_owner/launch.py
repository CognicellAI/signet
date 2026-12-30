"""Explicit, loopback-only first run. Rust owns wallet storage and verification."""
import asyncio
import hashlib
import json
from pathlib import Path

import httpx

from . import pages
from .client import OwnerClient, OwnerError


class Launcher:
    def __init__(self, binary: str, directory: Path, port: int, bundle: Path | None = None):
        self.directory = directory
        self.command = (binary, "--dir", str(directory), "--passphrase-stdin", "--no-cli-auto-prompt")
        self.port = port
        self.lock = asyncio.Lock()
        self.child: asyncio.subprocess.Process | None = None
        self.did = None
        self.example = None
        if bundle:
            with bundle.open("rb") as stream:
                raw = stream.read(4 * 1024 * 1024 + 1)
            if len(raw) > 4 * 1024 * 1024:
                raise ValueError("Example bundle too large")
            index = json.loads(raw)["index"]
            self.example = (bundle, "example/" + index["pack_id"], str(index["version"]),
                            hashlib.sha256(raw).hexdigest(), [item["op"] for item in index["operations"]])

    @property
    def initialized(self):
        return (self.directory / "wallet.age").exists()

    def render(self, csrf: str, message: str = "") -> str:
        def form(action, fields, label):
            return ('<form action="/setup" method="post" autocomplete="off">'
                    + pages.hidden("csrf", csrf) + pages.hidden("action", action) + fields
                    + pages.field("password", "Wallet passphrase (15 characters minimum)", kind="password", required=True)
                    + f'<button>{label}</button></form>')

        body = f'<p>Local wallet · <code>{pages.e(self.directory)}</code></p>'
        if message:
            body += f'<p role="alert">{pages.e(message)}</p>'
        if self.did:
            body += f'<p>Wallet identity <code>{pages.e(self.did)}</code></p>'
        if not self.initialized:
            body += form("create", pages.field("address", "HTTPS address for your wallet DID", required=True)
                         + pages.field("repeat", "Confirm passphrase", kind="password", required=True)
                         + pages.field("owner_key", "Path to the signed public Owner Key file on this computer")
                         + pages.checkbox("unprotected", "Disposable wallet only · anyone with the session token can grant authority")
                         + pages.checkbox("development", "Development only · allow unsigned example packs"),
                         "Create wallet")
        else:
            if self.example:
                _, name, version, digest, ops = self.example
                body += ('<article><h2>Unsigned development example</h2>'
                         + pages.details([("Name", name), ("Version", version), ("SHA-256", digest),
                                          ("Operations", ", ".join(ops))])
                         + form("install", pages.field("pin", "SHA-256 from your reviewed lock", required=True),
                                "Install unsigned example") + '</article>')
            body += (f'<p>Starting opens the agent listener on 127.0.0.1:{self.port}. '
                     'Stopping the companion process stops this wallet. Closing a tab leaves it running.</p>'
                     + form("start", "", "Unlock and start wallet"))
        return pages.page("Set up your wallet", body, signed_in=False)

    async def stop(self):
        child = self.child
        if child and child.returncode is None:
            try:
                child.terminate()
                await asyncio.wait_for(child.wait(), 8)
            except TimeoutError:
                child.kill()
                await child.wait()
            except ProcessLookupError:
                pass
        self.child = None

    async def submit(self, data: dict[str, str], client: OwnerClient) -> str:
        action = data["action"]
        secret = data["password"]
        if not 15 <= len(secret.encode()) <= 4096 or "\n" in secret or "\r" in secret:
            raise ValueError("Use a single-line passphrase of at least 15 characters")
        if action == "create" and not self.initialized:
            if secret != data["repeat"]:
                raise ValueError("Passphrases differ")
            args = ["wallet", "create", "--address", data["address"]]
            key = data.get("owner_key", "").strip()
            if bool(key) == ("unprotected" in data):
                raise ValueError("Choose a public Owner Key file or explicitly select a disposable wallet.")
            args.extend(["--owner-key", key] if key else ["--unprotected"])
            if "development" in data:
                args.append("--development")
        elif action == "install" and self.initialized and self.example:
            path, name, version, digest, _ = self.example
            if data["pin"] != digest:
                raise ValueError("The reviewed digest differs from the selected bundle")
            args = ["pack", "add-development", name, "--version", version, "--bundle", str(path),
                    "--confirm-sha256", digest]
        elif action == "start" and self.initialized:
            args = ["wallet", "start", "--listen", f"127.0.0.1:{self.port}"]
        else:
            raise ValueError("Refresh the setup page before continuing")
        token = self.directory / "owner.token"
        previous = token.stat().st_ino if token.exists() else None
        proc = await asyncio.create_subprocess_exec(
            *self.command, *args, stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.DEVNULL if action == "start" else asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL)
        self.child = proc
        ready = False
        try:
            async with asyncio.timeout(45):
                if action != "start":
                    output, _ = await proc.communicate(secret.encode())
                    if proc.returncode:
                        raise ValueError("Wallet command failed. Check the address, wallet and development settings.")
                    if action == "create":
                        self.did = output.decode().strip()
                        return "Wallet created. Review the identity before starting."
                    self.example = None
                    return "Development example installed."
                proc.stdin.write(secret.encode())
                await proc.stdin.drain()
                proc.stdin.close()
                while proc.returncode is None:
                    if not token.exists() or token.stat().st_ino == previous:
                        await asyncio.sleep(0.1)
                        continue
                    try:
                        wallet = await client.wallet()
                    except (OwnerError, httpx.HTTPError):
                        await asyncio.sleep(0.1)
                        continue
                    if self.did and wallet["wallet_did"] != self.did:
                        raise ValueError("Unexpected wallet identity")
                    ready = True
                    return ""
                raise ValueError("Wallet could not start. Check your passphrase and listener availability.")
        finally:
            if not ready:
                await self.stop()
