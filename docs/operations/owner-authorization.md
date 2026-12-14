# Owner authorization acceptance

The [implementation goal](../goals/owner-authorization-experience.md) follows the [owner experience proposal](../proposals/owner-authorization-experience.md). The [Owner API examples](../manual/reference/owner-api.md#review-and-confirm-an-owner-change) define the interface used by the companion and independent clients.

## Reproduce the checks

Run from the repository root. The browser suite requires Chrome. Its disposable wallets use fixture credentials and loopback endpoints.

~~~sh
cargo fmt --check
cargo clippy --locked --all-features --all-targets -- -D warnings
cargo test --locked --all-features
cargo build --locked --bin signet --example sdk_fixture
SIGNET_BIN="$PWD/target/debug/signet" uv run --no-project \
  --with './sdk/owner[web]' --with pytest --with pexpect --with playwright \
  pytest -q sdk/owner/tests
PYTHONPATH="$PWD/sdk/python/examples" uv run --no-project \
  --with ./sdk/python --with pytest --with pytest-asyncio \
  pytest -q sdk/python/tests/test_live_client.py
~~~

| Check | Evidence |
|---|---|
| Publication, deletion and rollback | [Wallet integration tests](../../tests/support/policies.rs) exercise both directions of attachment-only preview, omitted revisions, references, changed source, stale and concurrent confirmations, forced insertion failure and unchanged consumption. |
| First-party and independent authors | [Travel fixture](../../src/providers/owner_fixture.rs) compiles a visual choice using the described enum, and validates through the owner router. The live SDK suite runs a [second client](../../sdk/owner/tests/travel_client.py) against the same disposable wallet. It checks all eight verdicts and the review digest, confirms the change, then opens the published revision in a fresh native Cedar editor and compares its source. The fixture registers only within a test task. |
| Local and live decisions | The same fixture runs fixed-time examples against the local PDP and signed wallet calls, counts purchases, races concurrent approval, changes a quote, expires consent and revokes authority. It checks both agents, active and revoked grants after an encrypted handoff, with no authoring hints. |
| Browser and terminal | [Companion acceptance](../../sdk/owner/tests/test_live.py) covers keyboard operation, labeled fields, error focus and recovery, exact imported source, Slack posting, Stripe cumulative spend and S3 lifetime bounds. [Review tests](../../sdk/owner/tests/test_review.py) cover checked decimals, DST, missing evidence, external veto outcomes and noninteractive refusal. |
| Agent boundary | [Live Python client](../../sdk/python/tests/test_live_client.py) exercises signed requests, idempotency, uncertain outcomes and expiry of a target-enforced artifact. |

## First consumer exercise

AEPv2's Gitea operations are supplied by an external pack. To exercise a consumer pack set `SIGNET_CONSUMER_PACK` to a fixture directory containing `pack/pack.json`, the referenced manifests and `fixtures.json`. Use only disposable fixture credentials. Run the companion checks above with this environment variable set. The external test installs the pack, discovers each operation, pins its scope, prepares and simulates a new grant, confirms and compares its recorded pins and approval requirements. The test never invokes the real provider.

On 14 December 2026 the external Gitea pack passed all 44 provider fixture cases across 10 operations. The disposable wallet exercised all 10 through the common authoring contract. No live Gitea operation or production AEPv2 rollout is claimed. If a required resource identity will only exist after a previous action, review a separate grant when that identity is known. Installing a pack cannot establish that authority.

## Deferred human acceptance

Status on 14 December 2026 is **unmeasured**, deferred by the owner. Automated runs do not count as participant sessions. Keep the ADR-0019 memory target separate and open.

Before expanding templates or releasing, have five first-time owners independently create the travel grant, try economy and business examples, explain the total, cutoff and exception, and revoke it. Do not coach or supply JSON or Cedar. Record each outcome, unexpected scope changes, above-cap approval offers, observed errors, fixes and retests. Four owners must complete the exercise and explain all three constraints. Any unnoticed wallet-wide change or above-cap approval offer blocks release.

Have a Cedar-literate operator start from a blank file, correct an invalid field and stale guard, compare two revisions on separate agents, run saved cases and rebind only the intended grant. Record both grant revisions before and after, with anonymized observations. Never record credentials, request proofs, raw provider payloads or capability URLs.
