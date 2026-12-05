# Read one private GitHub issue’s state

The wallet executes `github.issue.state.v1` with an origin-bound bearer credential. The connector overlay binds every path argument by exact equality and permits one response field, `state`, with values `open` and `closed`. Alice approves the repository, issue number, expiry and use count through the existing owner grant API.

### Import and install

From the repository root, reproduce the included manifest from GitHub’s published JSON description.

```sh
curl -fsSL https://raw.githubusercontent.com/github/rest-api-description/b92256ce46b5b43d8b43e016c9a8158167a23b0a/descriptions/api.github.com/api.github.com.json -o /tmp/github-openapi.json
python3 scripts/import-openapi.py /tmp/github-openapi.json --op-id issues/get \
  --overlay examples/github-issue-state/overlay.json > /tmp/issue-state.json
diff examples/github-issue-state/manifest.json /tmp/issue-state.json
cargo run --locked -- --dir "$WALLET_DIR" install-manifest /tmp/issue-state.json
```

Install into an initialized, stopped wallet. Installation prints the canonical SHA-256 digest. Reinstalling the same manifest is idempotent. A changed definition needs a new operation name and grant. The complete definition travels with the wallet’s SQLite policy database and is verified when the wallet opens.

Start the wallet normally. Through the loopback owner API, connect an account with `credential.type = "http_bearer"`, `origin = "https://api.github.com"` and a fine-grained token for the selected private repository with **Issues: read**. After connecting the agent’s DID, approve a grant for that account and operation with this exact target, a future expiry, `limit_calls: 1`, and `step_up: false`.

```json
{"owner":"alice","repo":"finance","issue_number":42}
```

The signed A2A invocation supplies the same target as `args` plus the grant ID. A successful response includes a task artifact such as `{"state":"open"}`. The provider’s title, body and other fields are excluded.

### Acceptance

The local acceptance test counts upstream requests and checks the wrong issue, exact issue, idempotent retry and exhausted grant.

```sh
cargo test --locked imported_issue_state_one_scoped_read
```

To repeat against GitHub, set `SIGNET_GITHUB_OWNER`, `SIGNET_GITHUB_REPO`, `SIGNET_GITHUB_ISSUE` and `SIGNET_GITHUB_TOKEN` for your selected private issue, then run:

```sh
cargo test --locked live_imported_issue_state -- --ignored --nocapture
```

This live test uses a temporary wallet, local DID signer, owner approval and signed HTTP A2A requests. It reports the projected state. Both tests exercise the same wallet code. The supported import profile is OpenAPI 3.0 JSON, one GET with required string or positive integer path parameters, a 200 JSON object, and one allowlisted string field.
