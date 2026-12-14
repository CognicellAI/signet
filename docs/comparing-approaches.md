# Comparing agent authorization approaches

*Landscape snapshot: December 2026.*

Signet is one of several architectures for keeping long-lived credentials out of AI agents. The right tool depends on two questions: **who holds the credentials**, and **whether the agent and the account owner share an identity perimeter**.

## Architectural models at a glance

| Model | Representative projects | Who holds credentials | Identity & trust boundary | Execution & enforcement |
| --- | --- | --- | --- | --- |
| Builder-owned tool hubs | Composio, Arcade, Nango, Scalekit, Paragon | The agent vendor or tool-hub cloud | Vendor accounts and centralized OAuth apps | Tool catalog mounted by the agent (typically MCP or SDKs); OAuth scopes and runtime hooks |
| Enterprise IAM & IdP federation | Okta Cross App Access (XAA / ID-JAG), Auth0 for AI Agents, Keycard, Descope, WorkOS, Stytch, Entra Agent ID | Enterprise IdP or token vault | Shared corporate IdP governing workforce or first-party app users | OAuth/OIDC token exchange, FGA, and async approval (for example CIBA) inside one org |
| Local sandbox credential proxies | Infisical Agent Vault, OneCLI, Gatehouse, Prismor | Local host or sidecar beside the agent | Local process or container sandbox (`HTTPS_PROXY` + local CA) | Header injection on outbound HTTP requests from the owner's own local or sandboxed agent |
| Owner-controlled Wallet Agent | **Signet** | The account owner (self-hosted binary, or a portable wallet host) | Cross-org `did:webvh` (`SCID`, `portable: true`) with no shared IdP | Deterministic A2A `v1.0.0` proxy (`CapabilityAdapter`): typed request construction, spend/call/TTL bounds, Cedar and optional AuthZEN veto, atomic idempotency, `TASK_STATE_AUTH_REQUIRED`, and short-lived capabilities |

## How each model compares

### 1. Builder-owned tool hubs (Composio, Arcade, Nango, Scalekit, Paragon)

These platforms optimize for agent builders shipping multi-user SaaS integrations. The builder integrates a tool hub, and end users authorize OAuth connections whose tokens live inside the builder's or hub vendor's stack.

Signet inverts custody from the agent builder to the account owner. An owner connects accounts once to their own Signet wallet, pairs any number of external agents from different organizations over A2A `v1.0.0`, and sets per-agent limits, policies, and revocation from one place. Manifest packs (`signet-import` from OpenAPI 3.x and MCP catalogs) allow Signet to grow its provider catalog without hardcoding integrations into `signet-core`, while `did:webvh` portability keeps owners free to move their wallet across hosts or domains even if they choose a managed wallet host later.

### 2. Enterprise IAM & IdP federation (Okta XAA, Auth0 for AI Agents, Keycard, Descope, WorkOS, Stytch)

Enterprise identity platforms extend existing corporate IAM to AI agents. Okta Cross App Access (XAA, based on IETF ID-JAG and adopted as an MCP enterprise authorization extension), Auth0 Token Vault + CIBA, and Keycard give agents governed identities, token brokerage, and audit trails inside an organization's identity perimeter.

Those systems assume the agent, the user, and the target application federate through a shared IdP. Signet targets cross-organizational delegation where Company A owns the account, Company B operates the agent, and there is no shared IdP. Signet also sits directly on the execution path for coarse APIs, enforcing typed argument matchers, per-call and cumulative spend caps, atomic `(iss, request_id)` business idempotency, and allowlisted output projection beyond what standard OAuth scopes express.

### 3. Local sandbox credential proxies (Infisical Agent Vault, OneCLI, Gatehouse, Prismor)

Open-source local proxies share Signet's core rule that an agent should never hold raw API keys. Tools like Infisical Agent Vault and OneCLI run a forward MITM `HTTPS_PROXY` alongside a local or sandboxed coding agent, swapping placeholder headers for real secrets on outbound calls.

Those proxies are built for an operator's own local or container-sandboxed agent and are explicitly not designed to sit on the public internet authenticating outside parties. Signet is built for external callers across network and organizational boundaries: every `/a2a` request carries an RFC 9421 + RFC 9530 `Content-Digest` signature (or `request-proof+jwt`) verified against a pinned `did:webvh` history, and `WalletExecuted` adapters construct upstream requests from scratch from validated typed fields rather than forwarding arbitrary agent-crafted HTTP requests.

## Complementary infrastructure

Several projects in the agent and decentralized-identity ecosystems are complementary rather than competing:

- **Outbound agent gateways** (Agentgateway, Affinidi Agent Gateway): govern egress traffic on the caller side. A conforming gateway can enforce organizational outbound policy and attach RFC 9421 + RFC 9530 signatures on egress so the calling agent runtime holds zero private keys ([External gateway interop proposal](proposals/external-gateway-interop.md)).
- **DID key custody & hardware enclaves** (OpenVTC VTA, HSMs, KMS): plug behind Signet's `CustodyBackend` trait without changing Layer 2 policy or A2A transport code.
- **External policy engines** (OPA, Cerbos, Topaz, OpenFGA): interoperate with Signet's built-in OpenID AuthZEN 1.0 PDP client alongside embedded Cedar ([ADR-0019](decisions/0019-authoritative-pdp.md)).

## Choosing an approach

- **Use a local credential proxy** (Infisical Agent Vault, OneCLI) if you only want to keep static API keys out of a local or sandboxed coding agent with zero protocol changes.
- **Use enterprise IAM / XAA** (Okta XAA, Auth0, Keycard, Entra) if your agents and target apps already live inside one shared corporate IdP and OAuth scopes are granular enough.
- **Use a builder-owned tool hub** (Composio, Arcade, Nango) if you are building an agent app and your users are comfortable delegating OAuth tokens into your cloud stack.
- **Use Signet** when an external agent needs bounded, auditable, revocable access to accounts owned by another party who wants to keep custody, semantic spend/argument enforcement, and cryptographic portability under their own control.
