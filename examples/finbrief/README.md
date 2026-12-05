# FinBrief weekly close

Alice at Acme and Carol at Beta each have a weekly close file and their own Signet wallet. FinBrief uses one agent to review both files. Each customer connects once, approves four link issuances over 30 days, and can stop future access from their wallet.

## Run the demo

Build Signet and start FinBrief from the repository root. Python 3.10+ runs the demo services using its standard library.

```sh
cargo build --locked
python3 examples/finbrief/run.py --live-config /path/to/finbrief-dev.json
```

For an offline demo, use the built-in DID signer and deterministic CSV analyzer. The wallets, A2A requests, approval, scheduler, SigV4 signing, storage verification, and browser flow still execute.

```sh
python3 examples/finbrief/run.py --mock-agent
```

The launcher prints the location of a private `logins.json` containing disposable passwords and opens three separate loopback surfaces:
- **Demo Overview:** <http://127.0.0.1:8787> — explains the demo architecture, trust boundaries, 5-step walkthrough, and provides separate launch links for FinBrief and the Signet Wallet UI (plus collapsible disposable logins).
- **FinBrief App:** <http://127.0.0.1:8788> — customer weekly close portal and **Scheduler operator** view.
- **Signet Wallet UI:** <http://localhost:8789> — independent owner wallet boundary (separate origin/cookies). Open a separate browser profile or private window for Carol.

1. As Alice, sign in to FinBrief, click **Connect Signet**, and sign in to her wallet when prompted. Check the exact account and app origin. Click **Confirm connection**. FinBrief now shows **Connected · 0/4**.
2. Click **Enable Weekly Close Review**. Signet immediately presents one concrete question: “Allow FinBrief’s agent to get up to four download links for Acme’s exact object over 30 days, including background runs?” Alice can keep 4 or narrow the limit, deny, or click **Approve recurring access**. The pending invocation completes and FinBrief displays the agent’s finding. The first link counts toward the four.
3. Start Carol in her own browser session using the same steps. On Week 1, Acme’s largest variance is Receivables at −$18,400 and Beta’s is Inventory at +$7,300. Sign both customers out of FinBrief and watch both counters advance to `2/4` with a live countdown from the scheduler operator’s session. As the weekly CSV changes on Run #2, Alice’s dated review history records `Duplicate_Invoice_4081` (+$24,200) alongside Run #1.
4. After Alice reaches 2/4, open her wallet (which also lists connected agents and recent task audit entries) and click **Revoke access**. Her next scheduled request is denied. The app displays **Revoked** when the wallet gives that reason or **Access denied** when the hosted gateway returns a generic refusal. Her count stays at 2/4 while Carol advances to 3/4. Prior links retain their original short S3 expiry. The wallet counts **issuances**. FinBrief separately fetches the bytes directly from storage and sends them to the agent. Alice can re-request access anytime via **Request access again**.

A demo week lasts 60 seconds. Use `--week-seconds 604800` for a weekly cadence. The grant’s 30-day expiry uses real time in both modes. Ctrl-C shuts down the launcher’s children and discards the disposable wallets, jobs, owner tokens, and logins.

## Live integration

Supply a private JSON configuration in this shape. Use absolute paths. Obtain Bob’s DID and history through the agent’s published Agent Card and DID record. Configure the AGS identity-proof permission for Bob’s exact organization, tenant, agent, and the FinBrief workload. Newly created demo wallets have new DIDs each launch. AGS supports a policy-scoped `did:webvh:*` recipient rule for that use case.

```json
{
  "agent_did": "did:webvh:SCID:example.org:identity:bob",
  "agent_history_file": "/private/demo/bob.did.jsonl",
  "ags": {
    "url": "https://ags.example.org/v1/operator/agents/AGENT_ID/identity-proofs",
    "binding": {"organization_id":"ORG_ID","tenant_id":"TENANT_ID","agent_id":"AGENT_ID"},
    "token_url": "https://auth.example.org/realms/demo/protocol/openid-connect/token",
    "client_id": "finbrief-proof-requester",
    "client_secret_file": "/private/demo/ags.secret"
  },
  "kennel": {
    "url": "https://bob.example.org/a2a",
    "token_url": "https://auth.example.org/realms/demo/protocol/openid-connect/token",
    "client_id": "agent-scoped-client",
    "client_secret_file": "/private/demo/kennel.secret"
  }
}
```

Each client can alternatively read a short-lived token from its own `bearer_file`. FinBrief requests an onboarding proof over the exact Connect bytes. AGS enforcement obtains request-integrity proofs for the agent’s governed wallet calls. It calls the configured Kennel endpoint with an agent-scoped OAuth credential, sends the CSV in a new A2A message per customer and run, and reads the returned finding. The credentials have separate purposes.

The launcher starts a loopback S3-compatible GET fixture by default. It verifies the SigV4 signature, host, object, expiry, and per-bucket key before returning the CSV. To use an existing path-style S3-compatible service, add a top-level `storage` mapping with an entry for each of `alice` and `carol`. Each entry has `bucket` and `credential_file`. The file contains a Signet S3 credential with `type`, `region`, `endpoint`, `access_key`, and `secret_key`. Place a `weekly-close.csv` with columns `account,variance_usd` in each bucket. The built-in browser acceptance uses the Acme and Beta values above.

## Boundaries and verification

FinBrief and the wallet UI are separate loopback processes on different browser hosts. They have distinct cookies, passwords, CSRF tokens, and private role configurations. The wallet UI calls each owner API server-side. FinBrief receives public wallet metadata and signed responses. It verifies the card, DID history, wallet signature, account, origin, audience, and session challenge before recording the connection. Wallet addresses are selected from the demo’s provisioned customer accounts. All demo processes run under the launching OS user.

For the two-customer browser check, start a fresh demo with `--week-seconds 25`. Install Playwright Test in an optional test directory and point the runner at it. The check uses Chrome by default. Set `FINBRIEF_BROWSER=chromium` to use a Playwright-installed Chromium.

```sh
npm install --prefix /tmp/finbrief-browser @playwright/test
FINBRIEF_PLAYWRIGHT=/tmp/finbrief-browser/node_modules/@playwright/test \
  node examples/finbrief/tests/acceptance.cjs /path/printed/by/launcher/logins.json
```

Run the Connect contract check against a real AGS workload separately. It creates fresh wallets on ephemeral ports, obtains real HTTP signatures, checks byte tampering, inspects twice, confirms once, verifies the signed callback, and rejects replay with both the original and a newly signed proof.

```sh
python3 examples/finbrief/tests/ags_connect.py --live-config /path/to/finbrief-dev.json
```

### Governed hosted runs

The live backend uses its AGS credential only for the `peer-onboarding` proof at Connect. It authenticates to the Kennel agent with its own scoped access credential to start, poll and resume each review. Select that credential under **Configure → Runtime → Outbound A2A**, publish the revision, and verify the agent card advertises `https://cognicellai.com/extensions/outbound-peer/v1`. The access credential needs Send messages and Read tasks.

Provide two publicly reachable wallet endpoints under `wallets` when the agent runs remotely. Each entry has a `public_url` (HTTPS) and a local `listen_port` for its public wallet listener. Route the public wallet paths to that port. The owner API, customer logins, and storage credentials stay on loopback. For example, Alice and Carol can use two path prefixes on a shared public host with separate local listeners. The scheduler stores the verified endpoint and wallet DID on Connect and binds them to the new Kennel task. Each customer has separate, persistent A2A contexts for wallet operations and CSV analysis. Each scheduled review starts a new task. FinBrief sends the tool arguments as exact JSON text so integer grant bounds keep their type. On wake-up it uses the saved parent task and context. A lost task creation response stops that run to avoid duplicate issuance. The app checks the returned link against the customer's configured object and the storage service verifies the signature. Use synthetic CSVs for a shared-agent demo.

### Verify the wallet timeline against OTLP

Build Signet and install the Playwright dependency used by the browser acceptance test. Run from the repository root.

```sh
cargo build --release --locked
python3 examples/finbrief/tests/observability.py target/release/signet-core
```

The verifier starts disposable FinBrief wallets and a loopback collector. It matches Alice’s connection, completion, revocation, and denied attempt to exported logs and spans by their full IDs. It also checks the authenticated recent-events and metrics endpoints and scans captured telemetry and JSON stdout for fixture credentials, proofs, and signed links. The default run uses FinBrief’s local signer and synthetic storage.

Set `SIGNET_AUDIT_CHECKPOINTS=1` for wallet-signed custody digests in the demo, or pass `--audit-checkpoints` to `signet-core serve`. In an OTLP backend, use the `audit.checkpoint` event to locate a batch by wallet, service instance, and sequence range. [Checkpoint verification](../../docs/proposals/opentelemetry-observability.md#51-signed-checkpoints-cloudtrail--rfc-5848-pattern)
