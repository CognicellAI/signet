# Install and use a Signet manifest

A manifest describes one operation that Signet can execute using an owner's credential. Alice installs the reviewed definition and connects her provider account. She grants Bob's connected DID access to a particular target, with a call limit and expiry. Bob sends a signed A2A invocation. Signet checks the grant, executes the provider call, and returns only the fields in the manifest's output projection.

## Names

| Term | What it is |
|---|---|
| **Manifest** | The reviewed authority contract for one operation: input schema, grant bounds, output projection, optional preflight. Pinned by a canonical SHA-256 digest; the only durable artifact. |
| **Pack** | A signed transfer carton of manifests (`pack.json` + one file per operation). A distribution unit, not a runtime object — it dissolves into `policy.sqlite` and digest-named files on install. |
| **Provider** | A label threading manifests and accounts together. Not a component. |
| **Account** | The owner's credential for a provider (bearer, header key, Basic, OAuth 2.1 or SigV4). Independent of manifests. |
| **Grant** | Per-agent authority over one operation, pinning that manifest's digest. |
| **Adapter** | The runtime executor instance built from a manifest. |

The runtime only knows operations, grants, and adapters. "Provider catalog" means the set of reviewed manifests available to install, not a running service.

See the [pack guide](../docs/operations/manifest-packs.md) to inventory a provider, publish a reviewed pack and install several operations together.

## Pack-defined review and local signing

`sample_arguments` supplies a schema-checked example for policy simulation. Omit it to require explicit inputs. `review_fields` lists the required scalar identifiers and budget fields permitted in a signed remote review. Omission disables signed remote task review. Review those fields for sensitive values before admitting the pack.

For local signing, set `transport` to `sigv4_query`, `auth_scheme` to `sigv4`, `origin` to `credential` and `method` to `GET`. Set `signing_service` and a `max_ttl_secs` between 1 and 60. Pin every path parameter in the grant. The credential supplies the endpoint and region and must match the provider and service. The wallet signs locally and returns projected artifact fields. See the [example contract](../tests/fixtures/packs/s3/s3.presign.get.v1.json) and [provider boundary](../docs/decisions/0023-provider-packs-only.md).

## Catalog contents

`packs/` holds only verified, conformant catalog packs:

| Pack | Transport | Verification |
|---|---|---|
| [`linear`](linear/pack.json) | Remote MCP (OAuth 2.1, Streamable HTTP) | `live-verified` — recorded signed-agent run plus fixture conformance |
| [`slack`](slack/pack.json) | HTTP REST (bearer, OpenAPI-imported) | [`live-verified`](../docs/operations/acceptance.md#slack-pack-live-verification--8-december-2026) — live signed-agent run plus fixture conformance |
| GitHub, Stripe and S3 examples | HTTP and local SigV4 signing | Maintained in Signet Registry and mirrored under `tests/fixtures/packs/` for testing |

Every pack records its verification level per operation digest, never as a blanket pack badge:

- **`live-verified`** — passes the mock conformance harness and has recorded end-to-end execution from a signed DID agent against a real provider sandbox.
- **`fixture-verified`** — authored from an official OpenAPI/MCP contract and passes the full mock conformance harness, ready for live confirmation on first real deployment.

## Author a pack

Agents: load [`skills/pack-authoring/SKILL.md`](../skills/pack-authoring/SKILL.md) — it carries the pipeline, the curation rules, and the completion criteria below.

```sh
signet-import pack-scaffold --provider <name> --spec <openapi.json|https://…> \
  --ops op_one,op_two --out packs/<name> [--server https://base.url] [--profile-file profile.json]
# curate the TODOs: operation names, grant bounds, output projections
signet-import pack-build --pack-id <name> --dir packs/<name>
signet-import pack-fixtures --pack packs/<name> --out tests/fixtures/packs/<name>.json
# edit the canned responses to match the real provider, then:
signet-import verify-pack --pack packs/<name> --fixtures tests/fixtures/packs/<name>.json
```

`pack-scaffold` strips credential-shaped parameters, skips unsupported optional parameters with notes, and seeds descriptions from an optional provider-profile metadata file (fetched out-of-band; the tool never fetches). `pack-build` computes digests and `discovery_safe`; `pack-fixtures` synthesizes response skeletons by inverting the output projection and adds an out-of-bounds case automatically. Curation stays human: bounds, minimal outputs, and preflights are the decisions the digest pins.

## Verify a pack

The conformance runner executes each manifest against canned mock upstream exchanges through a real wallet service — grant checks, custody, dispatch, projection:

```sh
cargo build --locked --features import --bin signet-import
target/debug/signet-import verify-pack --pack packs/linear --fixtures tests/fixtures/packs/linear.json
```

The runner checks, per operation digest: `pack.json` digest and `discovery_safe` accuracy, the exact upstream request shape (method, path, headers, JSON or form body), the projected output, out-of-bounds denial, preflight fail-closed behavior, and manifest-drift rejection. It exits non-zero when any case fails and prints a per-digest report (`op`, `manifest_sha256`, per-case status and failures). Fixtures live in `tests/fixtures/packs/<pack>.json`; `cargo test --locked --all-features --test pack_conformance` runs the same runner over every catalog pack.

Mock fixtures prove that the wallet constructs the expected request, enforces bounds, and strips unlisted fields. They cannot prove that an author chose appropriate fields to disclose — that remains a human review decision supported by `manifest inspect`.

### Private HTTPS providers

Keep the provider's HTTPS origin in both the manifest and the fixture. Use synthetic credentials and add the usual `network` object to each operation's `account.credential`. For example, a cluster-local provider could use this fixture credential.

```json
{
  "type": "http_auth",
  "provider": "tickets",
  "origin": "https://tickets.svc.cluster.local",
  "auth": { "scheme": "bearer", "token": "<TOKEN>" },
  "network": { "access": "private", "allowed_addresses": ["10.43.0.99/32"] }
}
```

`verify-pack` validates the configured addresses and simulates network approval only in the disposable wallet for each case. It checks the original HTTPS origin and account binding before sending the request to its local mock. The mock refuses redirects. Leave wallet-managed approval state out of the fixture.

Offline verification assumes DNS matches the declared pins. It skips provider DNS lookups and the live HTTPS probe, so a pass establishes no evidence of reachability or TLS identity. A live wallet still requires [owner review and approval](../docs/decisions/0020-provider-network-trust.md).

## Inspect a manifest

`manifest inspect` renders the deterministic authority summary straight from the pinned digest — the same view the owner gets before approving a grant:

```sh
target/release/signet manifest inspect packs/linear/linear.issue.read.v3.json
```

The summary has four sections: the **upstream call** (method, origin, path template or MCP tool and protocol version, credential scheme, idempotency header), the **grant bounds** (required scope fields, budget field and unit, preflight), the **caller-chosen inputs** (every input the caller may pick freely, with its schema bounds and destination such as `json_body:/body`), and the **disclosed upstream fields** (`output_label ← /upstream/pointer`, including list projections with `max_items`).

Installed operations serve the same summary at the authenticated `GET /api/v1/operations/{op}/inspection` owner endpoint. Review both sections before installing: an unconstrained caller input and a sensitive upstream pointer are exactly what the digest pins.

## Provider intake checklist

Before a pack enters `packs/`, answer all three questions for every operation and record the evidence:

1. **Inputs** — closed `input_schema` from the provider's published contract; caller-chosen inputs bounded by length/range wherever the API allows.
2. **Delegation bounds** — `required_scope_fields` covering every boundable dimension; `budget_field` and `budget_unit` for anything priced; a 1-hop read-only `preflight` wherever provider state must be verified first.
3. **Output** — Review the minimal JSON projection or [declare an empty HTTP response](../docs/operations/manifest-packs.md#declare-an-empty-http-response). Exclude credentials, PII and unreviewed fields. Pin `upstream_output_schema` for MCP tools.
4. **Evidence** — `verify-pack` pass on the pack directory, first-time live install on a stock running wallet (no native-operation ID collisions), and dated live sandbox evidence per operation that claims `live-verified`.

Onboarding a new provider follows the [onboarding trial protocol](../docs/operations/onboarding-trial.md), which records measured stage timings and per-digest evidence.

## Remote MCP compatibility

A remote MCP server works with the declarative engine when it meets this envelope; anything outside it fails closed:

| Requirement | Detail |
|---|---|
| Transport | Streamable HTTP over HTTPS, one JSON-RPC `POST` per authorized call; reply as `application/json` or `text/event-stream` (bounded) |
| Protocol version | Manifest pins one of `2025-03-26`, `2025-06-18`, `2025-11-25`, or `2026-07-28`; the server must echo the pinned version during `initialize` ([ADR-0016](../docs/decisions/0016-mcp-revisions-and-inspection-summaries.md)) |
| Sessions | `initialize_session` optional with `2025-03-26`, `2025-06-18`, or `2025-11-25` (notification ack must be `202 Accepted`); `2026-07-28` is stateless with per-request metadata and no handshake |
| Auth | `bearer`, `basic`, `header_key`, or `oauth2` (pre-registered client; refresh token pasted or PKCE) |
| Results | `structuredContent` validated against the pinned `upstream_output_schema`, or one text block containing JSON (`parse_text_json`) |
| Origin | Fixed origin in the manifest — no tenant subdomains |


## Build and install

Run these commands from the repository root. Use an initialized, stopped wallet. The wallet passphrase prompt can also read an owner-only file via the global `--passphrase-file` option.

```sh
cargo build --locked --release --bin signet
cargo build --locked --features import --bin signet-import
target/release/signet --dir "$wallet" manifest add tests/fixtures/packs/github/github.issue.read.v1.json
target/release/signet --dir "$wallet" manifest add tests/fixtures/packs/github/github.issue.comment.v1.json
```

Each installation prints the SHA-256 digest of the canonical JSON. A repeated installation of an identical definition is safe. Changed semantics require a new operation name/version. An empty wallet has no provider operations. The same operation ID cannot be repinned to different bytes.

The wallet stores the digest on new grants, verifies it against the operation registry and the owner-only manifest file at evaluation and dispatch, and includes it in the security event. The encrypted transfer bundle carries the definitions and the sealed accounts. Normal backup restore revokes grants. Planned handoff preserves them under the existing handoff rules.

## Authorize the provider

For a bearer, custom header key, Basic credential, or pasted OAuth refresh token, feed the credential JSON to the local CLI on stdin. Protect the source file as a secret. The CLI prints the account summary. A running wallet accepts the same credential object inside `{"handle":"alice-github","credential":…}` at the authenticated owner endpoint `POST /api/v1/accounts`.

```sh
target/release/signet --dir "$wallet" account add alice-github < "$private_credential_file"
```

A GitHub bearer credential uses this shape:

```json
{"type":"http_auth","provider":"github","origin":"https://api.github.com","auth":{"scheme":"bearer","token":"<owner token>"}}
```

A pasted OAuth profile sets `auth.scheme` to `oauth2` and includes `token_url`, `client_id`, `client_auth_method`, `refresh_token`, and optionally `client_secret`, `resource`, and `scopes` in the same `auth` object. The wallet refreshes on first use if an access token and its Unix expiry are absent.

For providers that publish protected-resource and authorization-server metadata, the owner's client starts browser consent by calling authenticated `POST /api/v1/oauth/start` with `handle`, `provider`, `resource`, `issuer`, `client_id`, `client_auth_method`, optional `client_secret`, and `scopes`. Open the returned `authorization_url` in the owner's browser. Register the wallet's exact redirect URI with the provider (by default `http://127.0.0.1:8091/oauth/callback`). Signet validates the single-use state and issuer, exchanges the code with PKCE S256, and seals the credential under the account handle. The transaction expires after five minutes. The provider must issue a refresh token. Install an `oauth2` manifest for this account.

Signet targets the [OAuth 2.1 authorization-code flow](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-17#section-4.1) with S256 PKCE. The owner client opens the authorization URL in the system browser. Signet sends the registered redirect URI in the authorization request and omits it from the token exchange by default. For an issuer requiring the OAuth 2.0 token-request binding, the owner can set `oauth20_token_redirect_uri: true` at start. This sends the same registered URI during exchange. Signet retains granted scopes and rejects a response that exceeds an explicit scope request. Refresh requests use the retained scope.

Disconnect through the authenticated `DELETE /api/v1/accounts/{handle}` route to remove local custody and revoke linked wallet grants. Provider-side revocation is a separate action in the provider account.

## Review an imported definition

```sh
target/debug/signet-import openapi tests/fixtures/import/github-issue.json --op-id issues/get --out /tmp/github-read.draft.json
target/debug/signet-import mcp https://tools.example/mcp --tool lookup --out /tmp/lookup.draft.json
```

The OpenAPI importer reads one operation's input contract from a local JSON or YAML spec. It supports local component references, simple object composition and a closed schema subset. Review the operation name, provider, credential scheme, input limits, required scope fields, budget unit, audit reference and projected output fields. The checked-in GitHub manifests use `issue` as the public argument. The OpenAPI fixture names it `issue_number`. Keep the bindings and scope fields consistent with the chosen name.

The MCP importer takes one stateless HTTPS catalog snapshot. A tool annotation is only a review suggestion. Remove `review_suggestions` and resolve every TODO before installation. The executor defaults to a single JSON-RPC POST with a JSON reply. A reviewed manifest can select Streamable HTTP session initialization for a provider that requires negotiation. It validates the pinned structured output before projection. The optional legacy mode accepts one text block containing a JSON object that validates against the same schema.

The [Stripe manifest](../tests/fixtures/packs/stripe/stripe.refund.create.v1.json) illustrates a single same-origin GET before a mutation. It verifies the charge ID, currency and cumulative refunded amount, then assembles an idempotent form POST. The wallet budget and the provider preflight cover distinct limits. Provider and wallet state can change between two separate HTTP requests.

## Preserve the provider’s contract

Use the provider’s published MCP tool schema or OpenAPI response schema as the source of truth for field names and types. Record the operation, protocol or API version, and source alongside the manifest. For a pass-through operation, keep the original names, types, and values of the fields the owner permits. Select the smallest useful subset. If a tool publishes only an input schema, identify any output projection based on documentation or observed responses and test it against a fixture. An example gives evidence of a shape without guaranteeing it. If a required field changes, surface the mismatch for review. [MCP tool output schemas](https://modelcontextprotocol.io/specification/2025-11-25/server/tools#output-schema) · [OpenAPI media type schema](https://spec.openapis.org/oas/v3.1.1.html#media-type-object)

## Patch a manifest when a provider changes

The Linear create manifest sends the approved team and title. It passes through the observed provider fields `id`, `title`, and `url` under their original names. Bob supplies the returned `id` directly as the read operation’s `id`. The issue ID identifies a record. Alice’s wallet still checks authorization for the read. These manifests describe the fields observed in Linear’s MCP JSON text result. They do not claim that Linear published this as a formal output schema. Earlier versions remain available for pinned grants. [Create manifest](linear/linear.issue.create.v2.json) · [Read manifest](linear/linear.issue.read.v3.json)

Both manifests set `initialize_session: true` for the pinned MCP protocol version. Signet negotiates a fresh session, accepts JSON or bounded SSE replies, and uses the same authenticated endpoint throughout the call. The transport sends the tool invocation once. A disconnection after dispatch leaves an ambiguous write charged. [MCP Streamable HTTP transport](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)

By default, the wallet rejects extra upstream fields. A builder may set `discard_unlisted_upstream_fields: true` to discard extra top-level fields before validating the declared upstream schema. The output projection then selects only reviewed values. If a required field disappears or changes type, validation fails. Signet never searches for an alternative field or coerces a value to make it fit. The builder can publish a new operation version with the corrected schema and projection. Alice installs that version and authorizes it separately. Her existing grants stay pinned to the original definition.

## Call from a DID agent over A2A

The [A2A wire contract](../docs/contracts/a2a-v1.md) describes pairing, grants, task polling and request proofs. The JSON part for one read looks like this:

```json
{"action":"invoke","op":"github.issue.read.v1","wallet_did":"<Alice DID>","grant_id":"<approved grant>","request_id":"<stable ID for this read>","args":{"owner":"acme","repo":"project","issue":42}}
```

The agent signs each transmission. An identical business request ID recovers the original wallet task. After approval, the caller can collect the result with a signed A2A `GetTask` request.

## Acceptance evidence

On December 5, 2026, a gateway-backed DID agent sent two governed A2A calls against Alice's disposable wallet holding a GitHub credential and separate single-use grants. For the write, the installed input schema also pinned the exact test comment text.

| Operation | Peer task | Signet task | Independent GitHub check |
|---|---|---|---|
| Issue read | Verified | `tsk_8s72B0N25kxZkQMURIIP6A` | The issue state matched the wallet projection, `open`. |
| Issue comment | Verified | `tsk_PvyvTvCOi61KqV7WYYZTqw` | Comment matched the authorized body, author and issue. Cleanup deleted that comment and a subsequent GET returned 404. |

The GitHub run used a GitHub CLI bearer credential supplied to the wallet. OAuth discovery, callback validation and refresh rotation were exercised with a loopback test issuer. The test restored staging signing and recipient permissions, revoked the disposable management credential, and removed the disposable tunnel.

The live Linear run verified OAuth-backed provider MCP and an approved read through the same agent-facing A2A interface. [Execution and app handoff](../docs/operations/acceptance.md#declarative-manifests-on-main)

Run `cargo test --locked --all-features` to exercise signed A2A, SQLite and file pin changes, export/restore, OpenAPI import, MCP response projection, PKCE, and concurrent refresh.


## Authenticated discovery

Review the entire portable pack before admission. Public provider constants such as Stripe refund reasons are valid in enums. Keep credentials, private resource identifiers and owner-specific choices out of every field, including examples and descriptions. The wallet checks structure and common credential patterns. Human review must establish meaning. Installation records the admitted manifest digest. Only paired agents with a listing or qualifying grant receive the full schema. [Discovery contract](../docs/contracts/a2a-v1.md#43-getextendedagentcard)
