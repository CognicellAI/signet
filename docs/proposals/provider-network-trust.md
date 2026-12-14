# Owner-controlled provider network trust

**Decision** · [ADR-0020](../decisions/0020-provider-network-trust.md)

## Owner story

I run a Git service inside my home network. I want to let an agent use a particular repository without publishing that service on the internet or giving the agent general access to my LAN.

I install the operation, seal an HTTP credential and specify the canonical HTTPS origin and the exact addresses I expect. The connection starts disabled. I request a check, review the provider, handle, host, port, addresses and certificate authority, then confirm that review. I separately grant the operation through the usual owner interface. I can withdraw network access while retaining the credential and grants.

## Boundary

Cedar remains the only authorization engine. Even after a local allow, custody can release an HTTP credential only for its bound origin through an active, verified connection. Agents and packs cannot add trust. A global private-network switch would also widen unrelated requests, including discovery and token exchange. Keep those clients public-only.

The unit of trust is one account. Native adapters using origin-bound HTTP authentication, declarative HTTPS and outbound MCP share the same transport. Fixed public APIs, S3 presigning, inbound A2A, DID resolution, imports, AuthZEN and OAuth discovery and refresh get no private exception. Private connections use bearer, basic or header-key credentials. Private OAuth would need independent issuer and token endpoint review.

## Owner contract

Seal an account through `POST /api/v1/accounts` or the existing credential file interface. Omitting `network` retains public-only behavior.

```json
{
  "type": "http_auth",
  "provider": "gitea",
  "origin": "https://git.home.example:8443",
  "auth": {"scheme": "bearer", "token": "<owner secret>"},
  "network": {"access": "private", "allowed_addresses": ["192.168.1.50/32"]}
}
```

Use exact IPv4 or IPv6 addresses, optionally with a host prefix (/32 or /128). Private access accepts RFC 1918 and unique-local IPv6 addresses. Loopback requires explicit `loopback` access. For a private CA, supply `ca_pem` on that connection. The review displays its SHA-256 fingerprint. Never disable TLS verification.

1. Seal the credential. This performs no provider request.
2. Request `POST /accounts/{handle}/network/preview` on the authenticated owner API. This explicitly authorizes a credential-free HTTPS HEAD to the origin root. Any HTTP status proves the TLS connection succeeded. Ignore response data and never follow redirects.
3. Confirm via `POST /accounts/{handle}/network` with the returned `review_id`. Repeat validation and reject changes. A new connection, revocation or restore invalidates previous review IDs.
4. Withdraw via `DELETE /accounts/{handle}/network`. Account removal also revokes grants. An already dispatched request cannot be recalled.

## Transport and lifecycle

Resolve the complete address set before each invocation. Require exact equality with the approved set. Pin the validated addresses in a fresh client for the invocation, retaining the HTTPS hostname for certificate validation. Refuse mixed networks, link-local and metadata addresses, destination changes, proxies and redirects. Check connection identity before injecting credentials and check origin and revocation again at send time. An invocation can reuse the same pins across preflight and MCP session calls. A changed DNS set fails closed. Changing the allowlist requires replacing the account and reviewing it again.

Store connection definitions and approvals in the encrypted vault. Ordinary restarts retain approval. On backup recovery and handoff restore, clear approval and rotate review identity before activating the destination, including after a domain rename. Preserve the existing grant recovery rules. Do not export addresses, PEM, secrets or probe responses to telemetry.

## Acceptance

Exercise exact and mixed DNS answers, IPv4 and IPv6 literals, wrong ports, stale confirmations, TLS mismatch, private CA isolation, redirection, revocation and transfer. Confirm that unapproved connections cannot dispatch, that a grant alone cannot enable private access, and that public traffic retains the guarded resolver. Measure the cost as one DNS resolution and an isolated TLS connection per private invocation plus the owner-requested verification probes. Public invocations require no extra network round trip.

## Verification notes

Run `cargo test --locked --lib network::tests` for address classification, exact answer sets, forged approvals and transport confinement. With a built wallet and OpenSSL on the test host, run `SIGNET_BIN="$PWD/target/debug/signet" pytest sdk/owner/tests -k network_review` in the owner SDK test environment. The fixture generates a temporary CA and certificate and changes no system roots. It checks a signed HTTP invocation, an MCP tool call, TLS name mismatch, redirection, revocation and handoff through the actual owner API.

The connection uses [reqwest’s address overrides and scoped TLS roots](https://docs.rs/reqwest/0.13/reqwest/struct.ClientBuilder.html). Its private IPv6 exclusions include the unique-local metadata endpoints documented by [EC2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html) and [Compute Engine](https://docs.cloud.google.com/compute/docs/metadata/overview). Operators should keep network-level controls in place for environment-specific management endpoints.
