# Signet Owner Companion

Use the companion with a running Signet wallet. The web app and CLI connect to
the loopback Owner Control API and read `owner.token` from the wallet directory.

Install from a source checkout:

```sh
python -m pip install './sdk/owner[web]'
python -m signet_owner.web --dir ~/.signet/wallet
signet-approve tasks ls --dir ~/.signet/wallet
```

The web companion opens a browser with a single-use sign-in link. The link
expires in five minutes, and the browser session lasts 15 minutes. Restart the
companion to issue a new link. Use `--no-open` to print the link for manual entry.
The CLI works without the `web` extra.

```python
from pathlib import Path
from signet_owner import OwnerClient

async with OwnerClient(wallet_dir=Path.home() / ".signet" / "wallet") as owner:
    print(await owner.wallet())
    async for event in owner.events():
        if event["kind"] == "reconcile":
            print("Task count:", len(event["tasks"]))
        else:
            print("Task event:", event["kind"])
```

The SDK opens the live stream before reconciling tasks and recent events on each
connection. A reconciled snapshot can overlap a buffered event. Consumers should
apply both by task ID. The SDK reloads the token from disk after a wallet restart
when initialized with a wallet directory.

The web app binds to `127.0.0.1:8092` by default. Run it on the wallet host and
use the browser on that machine. The owner token never enters the browser.
See the [owner manual](../../docs/manual/wallet-owners/owner-companion.md) for
the browser and CLI workflows.

## Acceptance tests

Build the wallet from the repository root, then run the owner tests. The live
checks use a disposable wallet, synthetic credentials, and Chrome for the browser
flow. The test for the interactive CLI uses a pseudoterminal.

```sh
cargo build --locked --bin signet-core
python -m pip install -e './sdk/owner[web]' pytest playwright pexpect
SIGNET_CORE=target/debug/signet-core python -m pytest -q sdk/owner/tests
```
