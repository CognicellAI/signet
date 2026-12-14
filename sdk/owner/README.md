# Signet Owner Companion

Use the companion with a running Signet wallet. The web app and CLI connect to
the loopback Owner Control API and read `owner.token` from the wallet directory.

PyPI publication is pending. Install the browser companion from a Signet source checkout with Python 3.11 or later.

```sh
python -m pip install './sdk/owner[web]'
python -m signet_owner.web --dir ~/.signet/wallet
signet-approve tasks ls --dir ~/.signet/wallet
```

Once the package is published, use `python -m pip install 'signet-owner[web]'` on
the wallet host for the browser, or `python -m pip install signet-owner` for
the SDK and CLI alone.

To install on a wallet host without a checkout today, build the package and its
dependencies on a machine with the same OS, CPU architecture, and Python version.
Run `python -m pip wheel --wheel-dir wheelhouse './sdk/owner[web]'` in the checkout,
copy `wheelhouse/` to the wallet host, and run
`python -m pip install --no-index --find-links wheelhouse 'signet-owner[web]'`.

The web companion opens a browser with a single-use sign-in link. The link
expires in five minutes, and the browser session lasts 15 minutes. Restart the
companion to issue a new link. Use `--no-open` to print the link for manual entry.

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
cargo build --locked --bin signet
python -m pip install -e './sdk/owner[web]' pytest playwright pexpect
SIGNET_BIN=target/debug/signet python -m pytest -q sdk/owner/tests
```

## Review authorization changes

The wallet always evaluates locally with Cedar. Choose AuthZEN in the companion to add a post-allow veto. The Policies page shows wallet-wide and attached revisions. The Grants page shows the generated permit, digest, usage and exact bindings. The approval inbox includes the decision and revision IDs that the wallet checks on confirmation.

```sh
signet-approve policies ls
signet-approve grants ls
signet-approve policies put office-hours policies/library/office-hours.cedar --revision 1
signet-approve grants create grant.json
signet-approve grants rebind changes.json
signet-approve grants revisions GRANT_ID
```

Run these commands on the owner host. Supply `--dir` when using a non-default wallet directory. A disabled revision applies only through explicit attachments. For each step-up rule, the policy ID and revision must match the approval guard. The CLI displays the proposed change and asks for confirmation in a terminal. Noninteractive changes require the reviewed digest. EOF never confirms. The same authorization contract is available to every editor.

~~~sh
signet-approve authorization describe
signet-approve authorization validate policy.json
signet-approve authorization prepare change.json
signet-approve authorization simulate suite.json
signet-approve authorization confirm change.json --review-digest "$REVIEWED_DIGEST"
signet-approve authorization export office-hours 1 office-hours.cedar
signet-approve authorization activity
~~~

The async SDK exposes `describe()`, `validate(policy)`, `prepare(change)`, `simulate(change, scenarios)`, `confirm(change, review_digest, confirm_delete=None)` and `export_policy(id, revision)`. Check `OwnerError.details` for diagnostics or a refreshed conflict review. To delete, supply the exact typed ID using `--confirm-delete` or `confirm_delete`. The Rust CLI supports `signet owner grants create --prepare` with the usual flags. Save the resolved `change.grant` to a file and confirm it with `signet owner grants create --from grant.json --review-digest "$REVIEWED_DIGEST"`.

[Owner API and sample documents](../../docs/manual/reference/owner-api.md#review-and-confirm-an-owner-change).

See the [wallet policy guide](../../docs/operations/wallet-policy.md) for request bodies and simulation.
