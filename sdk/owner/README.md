# Signet Owner Companion

Choose a running local wallet or explicitly launch setup. The web app and CLI connect to
the wallet-local Owner Control socket on macOS and Linux and read `owner.token` from the wallet directory.

PyPI publication is pending. Install the browser companion from a Signet source checkout with Python 3.11 or later.

```sh
python -m pip install './sdk/owner[web]'
python -m signet_owner.web --dir ~/.signet/wallet
signet approval list --dir ~/.signet/wallet
```

### Create a wallet from the browser

Build the matching Rust binary with `cargo build --locked --bin signet`. From the checkout, after installing the Python package, choose an unused private wallet directory.

```sh
PATH="$PWD/target/debug:$PATH" python -m signet_owner.web --setup --dir "$HOME/.signet/trial"
```

1. Open the local, single-use link in a trusted browser. Check the wallet directory. Provide the HTTPS address for your DID, choose a passphrase of at least 15 characters and confirm it. Keep the passphrase in a password manager. Development mode admits unsigned examples and still permits real provider calls.
2. Choose **Create wallet**. Verify the displayed DID. Creation leaves the wallet stopped. Closing the browser here is safe. Run the same setup command to resume.
3. For an unsigned example, start setup with `--setup-bundle /absolute/path/to/bundle.json` and choose development mode at creation. Check the displayed operations and version, then enter the SHA-256 from the independently reviewed [registry lock](../../docs/operations/development-registry.md). Choose **Install unsigned example** before starting. A local file cannot tell you if a version was withdrawn. Use **Manifest packs** for ordinary live installs.
4. Choose **Unlock and start wallet**. The companion starts Signet with a local agent listener on port 8090. Use `--agent-port PORT` if occupied. The owner socket stays in the selected directory. The local browser and companion handle your passphrase during setup. The Rust child receives it over a private pipe. Keep browser extensions, shell environment and the selected executable trustworthy.
5. In **Accounts**, connect the provider and review verification before the read. Stop a sandbox exercise if verification returns live or unknown. In **Connect**, verify the caller DID. Review discovery separately in **Agents**. Open **Give access** to set bounds, simulate and confirm. Check **Approvals** for pending work and **Wallet** for recent activity.

Closing a tab leaves the process running. Stop the companion normally with Ctrl-C to stop a wallet it launched. After a crash, check `signet --dir "$HOME/.signet/trial" wallet status` before starting again. Use the ordinary companion without `--setup` to attach to an already running wallet. It will leave that process running when it exits.

### Open an existing wallet

Both clients accept `--profile NAME` for a wallet configured with `signet configure --profile NAME`. The companion checks the expected wallet DID at startup. For explicit TCP use `--owner-url http://127.0.0.1:8091` with the companion.

Once the package is published, use `python -m pip install 'signet-owner[web]'` on
the wallet host for the browser, or `python -m pip install signet-owner` for
the SDK alone. Install the Rust signet binary for CLI commands.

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
signet policy list
signet grant list
signet policy create --id office-hours --file policies/library/office-hours.cedar --revision 1
signet grant create --cli-input-json grant.json
signet grant rebind changes.json
signet grant revisions GRANT_ID
```

Run these commands on the owner host. Supply `--dir` when using a non-default wallet directory. A disabled revision applies only through explicit attachments. For each step-up rule, the policy ID and revision must match the approval guard. The CLI displays the proposed change and asks for confirmation in a terminal. Noninteractive changes require the reviewed digest. EOF never confirms. The same authorization contract is available to every editor.

~~~sh
signet policy schema
signet policy validate --file office-hours.cedar --id office-hours --revision 1
signet policy prepare change.json
signet grant simulate suite.json
signet policy confirm change.json --review-digest "$REVIEWED_DIGEST"
signet policy export office-hours 1 office-hours.cedar
signet activity list
~~~

The async SDK exposes `describe()`, `validate(policy)`, `prepare(change)`, `simulate(change, scenarios)`, `confirm(change, review_digest, confirm_delete=None)` and `export_policy(id, revision)`. Check `OwnerError.details` for diagnostics or a refreshed conflict review. To delete, supply the exact typed ID using `--confirm-delete` or `confirm_delete`. The Rust CLI supports `signet grant create --prepare` with the usual flags. Save the resolved `change.grant` to a file and confirm it with `signet grant create --cli-input-json grant.json --review-digest "$REVIEWED_DIGEST"`.

[Owner API and sample documents](../../docs/manual/reference/owner-api.md#review-and-confirm-an-owner-change).

See the [wallet policy guide](../../docs/operations/wallet-policy.md) for request bodies and simulation.

### Review standing access

Start with a single call and one hour. Include `limit_calls`, `expires_at` and `budget_max` in each grant. Set an unmetered budget to null. A null call ceiling, expiry or metered budget requires a separate owner choice. Review each entry in `limit_review`, including usage and the lifetime of issued artifacts. Unattended access can repeat until a remaining ceiling or policy stops it, or you revoke it.

For a new unmetered grant with no call ceiling or expiry, pass `acknowledgements={"0": ["no_call_limit", "no_expiry"]}` to `confirm` after the owner has accepted both. For the terminal command, use `--acknowledge 0:no_call_limit --acknowledge 0:no_expiry`. Never automatically copy the wallet's required choices into a confirmation. Review afresh after any change.

For incoming requests, `signet approval watch` shows the immediate action and future access. With the SDK, pass the reviewed task ID, credential choice, any narrower limits, the review timestamp and a sorted list of retained acknowledgements to `approve`. The SDK binds those choices to the pending decision. Omit overrides to retain requested limits. Use `step_up=False` only after explicit consent for unattended use. Approval of an existing grant takes no overrides. See the [owner API](../../docs/manual/reference/owner-api.md).
