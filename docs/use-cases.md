# Signet Use Cases & Real-World Scenarios

**Strategy & product landscape · 4 December 2026 (v3 · A2A 1.0 Wallet Agent) · Cross-industry and outside-the-box applications of asymmetric delegation.** [v3 Proposal](v3-a2a-wallet-agent-proposal.md) · [README](../README.md) · [Stakeholders](stakeholders.md) · [PRFAQ](prfaq-signet/prfaq-signet.md) · [ADR-0007](decisions/0007-a2a-wallet-agent-architecture.md)

## The underlying problem: Asymmetric Delegation

Almost every existing identity and access system (OAuth 2.0, SAML, Okta, AWS IAM) was built for **trusted employees inside one perimeter** or **trusted first-party applications**. Today’s agent-auth platforms (Auth0 Token Vault, Arcade, Composio, Descope) keep custody in the *agent vendor’s* cloud, while Okta Cross App Access (XAA) stops at a single enterprise identity provider.

None was designed for **Asymmetric Delegation**: letting an **untrusted, prompt-injectable, cross-organizational actor** (an outside AI agent, vendor SaaS bot, CI runner, or autonomous machine) trigger **specific, bounded, irreversible real-world side effects** while the **resource owner**:
- keeps broad credentials strictly inside their own deterministic Wallet Agent (**zero LLM in the trust path**), enforcing limits via pluggable `CapabilityAdapter`s (`WalletExecuted` semantic egress proxying or `TargetEnforced` short-lived cryptographic capabilities),
- enforces exact argument, dollar, cumulative budget, quota, business idempotency (`request_id`), and time limits—plus async `TASK_STATE_AUTH_REQUIRED` confirmation on sensitive edges over **A2A 1.0**,
- verifies cryptographic identity continuity (`did:webvh`) across organizational walls without a shared corporate IdP or static host secrets, and
- retains unilateral next-call revocation and cryptographic proof of who asked.

Because `signet-core` ships as an **`8.7 MB` headless, single-binary Rust Wallet Agent** with 5-table SQLite, local `age` custody, offline `--history-dir` DID mirrors, and pluggable `CustodyBackend` / `CapabilityAdapter` seams, the same contract unlocks high-stakes scenarios far beyond developer demos.

> **Evidence boundary (`main`):** Today `signet-core` implements strict A2A `v1.0.0` JSON-RPC (`GetExtendedAgentCard`, `SendMessage`, `SendStreamingMessage`, `GetTask`, `CancelTask`, `SubscribeToTask` SSE), browser-mediated Connect, declarative HTTP & outbound MCP capability manifests (`signet-import` from OpenAPI 3.x/MCP, OAuth 2.1 PKCE, plus compiled `s3.presign.get.v1` SigV4, `stripe.refund.create.v1`, and `github.issue.comment.v1`), Case 5A/5B `did:webvh` portability, 5-Ws OTel observability, live cross-process **AGS** / **KennelAMS** / **Cognition** interop, and the standalone Python [`signet-client`](../sdk/python/README.md) SDK + **Google ADK** toolset adapter. OpenVTC VTA custody, Verifiable Presentations, payment mandates, pluggable Rego/Cedar/AuthZEN PDPs, and hardware BYOW enclaves remain future extensions.

---

## 1. Industry scenarios

### B2B (Immediate commercial & ecosystem wedge)

Where **Company A owns the account and Company B operates the agent**—no shared Okta tenant, and no willingness to hand over standing secrets:

| Scenario | Native auth failure | How Signet solves it |
|---|---|---|
| **Recurring FinOps & Automated Reporting SaaS (e.g., *FinBrief*)** | Giving an external reporting SaaS standing AWS IAM keys exposes every file in the bucket—and sharing one SaaS agent across Alice and Carol risks cross-tenant data leaks. | Alice connects her Signet Wallet Agent to FinBrief via browser-mediated Connect and approves 4 downloads of `weekly-close.csv` over 30 days (`TargetEnforced` 60s SigV4 links). FinBrief’s KennelAMS + AGS agent runs unattended weekly reviews after Alice signs out; revoking Alice’s grant stops her next run cold while Carol’s authorized run continues unaffected. |
| **Outsourced Support & Billing Agencies** | Stripe restricted keys (`Refunds: Write`) cannot cap refund dollars, enforce cumulative spend budgets, strip customer PII, or pause for approval. | Merchant runs Signet with `stripe.refund.create.v1` (`WalletExecuted`): pre-flights charge currency, enforces `$50` per-call cap + cumulative `budget_max`, `auto <= $25`, `TASK_STATE_AUTH_REQUIRED` above `$25`, deterministic `Idempotency-Key` retry safety, and PII-stripped output—without vendor servers ever touching the Stripe key. |
| **Managed Service Providers (MSPs) & External SecOps / SRE** | Handing an MSP an over-privileged AWS IAM role or Cloudflare `Zone DNS: Edit` token creates a catastrophic supply-chain blast radius. | Client runs Signet inside their VPC. External 3 AM incident-response agent (`did:webvh`) pulls bounded S3 logs (`TargetEnforced`) and updates only one Cloudflare WAF blocklist or `staging.*` DNS record (`WalletExecuted`). Ending the MSP contract disconnects the agent in one call—zero secret-rotation panic. |
| **Supply Chain & Trading-Partner Automation** | Giving logistics brokers or suppliers permanent ERP/inventory service accounts creates broad lateral-movement risk across trading partners. | Manufacturer grants a partner’s `did:webvh` agent access scoped strictly to `po_id == "PO-9941"` and quantity/dollar bounds over A2A 1.0—replacing brittle EDI portals with verifiable per-partner attribution. |
| **E-Commerce Merchandising & Returns Agencies** | Shopify scopes (`write_discounts`, `write_orders`) are store-wide; one prompt injection mints a 100%-off global coupon or dumps customer PII. | Store owner caps an external agency’s agent to single-use discounts `<= 15%` on one collection, max 10 calls, or order refunds under `$75`. |

### Government, defense & public sector

Cloud-hosted multi-tenant auth brokers are frequently disqualified in government and defense. Signet’s `8.7 MB` single-binary Rust footprint, offline DID mirror support (`--history-dir`), encrypted handoff, portable `did:webvh` domain rename, and future HSM/OpenVTC VTA custody fit air-gapped and sovereign deployments naturally:

- **Inter-Agency & Coalition "Need-to-Know" Data Sharing:** Agency A and Agency B do not share an identity provider and cannot route credentials through a third-party SaaS vault. Agency A deploys Signet in front of its object store; Agency B’s analytical agent (`did:webvh`) receives exact-object, time-boxed `TargetEnforced` download links for one case folder over A2A 1.0 with tamper-evident receipts and unilateral next-call cutoff.
- **Task-Order-Bound Contractor Governance:** External GovTech and defense contractors’ AI agents receive grants tied directly to task-order boundaries and expiration dates, eliminating standing contractor credential sprawl.
- **Citizen-Controlled Public Services *(Gate 3–4 BYOW + VCs)*:** A citizen grants a third-party tax or benefits-navigator agent permission to present one verifier-bound Verifiable Presentation (`TargetEnforced` via OpenVTC VTA) or submit one bounded filing (`WalletExecuted`) with physical phone/hardware tap approval—never surrendering permanent government login credentials.

### Healthcare & life sciences

HIPAA’s **Minimum Necessary Standard** requires disclosing only the minimum protected health information (PHI) required for a specific task, yet EHR/FHIR OAuth tokens and imaging buckets are typically broad:

- **Prior-Authorization, Medical-Coding & RCM Vendors:** A hospital runs Signet inside its own HIPAA perimeter. For Case #8821, an external vendor’s `did:webvh` agent gets a 24-hour grant restricted strictly to `patient_id == "P-8821"` (`WalletExecuted` FHIR proxy with output allowlisting) and `s3://dicom/case-8821/*` (`TargetEnforced`), never exposing the rest of the hospital’s patient population or leaking broad EHR tokens outside the firewall.
- **Clinical Trials (Pharma Sponsor ↔ CRO):** Sponsors grant external Contract Research Organization (CRO) or biostatistics agents exact blinded dataset reads or structured EDC updates with per-agent cryptographic audit receipts.
- **Patient-Directed Care Coordination *(Gate 3–4 BYOW)*:** A patient shares one specific MRI bundle or lab panel from a personal health vault with a second-opinion AI or caregiver agent for 48 hours, stopping further access with one tap.

---

## 2. Outside-the-box scenarios (overlooked problems Signet solves)

### 1. "Reverse OAuth" — Enterprise sales acceleration for AI startups
- **Overlooked problem:** Early-stage B2B AI startups routinely stall in enterprise security review because large buyers refuse to hand OAuth refresh tokens or API keys to a small startup’s cloud.
- **Signet play:** The AI startup flips the trust pitch: *"Our servers never touch your credentials. Run this `8.7 MB` Apache-2.0 Signet Wallet Agent inside your own VPC, connect our agent’s `did:webvh` over A2A 1.0, and enforce your own dollar, resource, and approval limits."* Signet becomes a **deal-unblocker** for AI vendors, creating natural B2B2B pull.

### 2. A "Non-Human Firewall" for local dev tools & CI runners *([experimental local bridge](experimental/local-mcp-bridge.md))*
- **Overlooked problem:** Developers and CI pipelines routinely expose `~/.aws/credentials`, `NPM_TOKEN`, `GITHUB_TOKEN`, and `STRIPE_API_KEY` directly to local coding agents and open-source skills. One compromised skill or prompt injection exfiltrates every secret on the machine or publishes a trojanized package.
- **Signet play:** Strip raw secrets out of `.env` and CI runner environments completely. Put credentials in a local Signet Wallet Agent (using A2A directly in CI or a lightweight local MCP bridge for desktop IDEs): *"Coding agent can deploy to `staging` automatically, but `npm publish` or `prod` requires my 1-tap approval."* A compromised skill cannot steal a secret that does not exist in its process environment.

### 3. Rail-agnostic "Spend Governor" for agentic commerce (Fiat, AP2, x402 & Crypto)
- **Overlooked problem:** Giving an autonomous agent a raw virtual credit card or crypto private key means one prompt injection drains the entire balance in seconds.
- **Signet play:** Place Signet as a programmable spending deadbolt in front of Stripe (`WalletExecuted`), virtual card issuers, AP2 payment mandates (`TargetEnforced`), HTTP `x402` micropayments, or crypto transaction signing—enforcing recipient allowlists, cumulative `budget_max` caps, and approval thresholds before any value moves.

### 4. Physical infrastructure, edge IoT & robotics micro-leasing *(Gate 3–4 Hardware/Edge BYOW)*
- **Overlooked problem:** As autonomous delivery robots, EV chargers, smart locks, lab automation, and edge compute nodes proliferate, physical asset owners need to grant **strangers’ autonomous machines** brief physical access without handing a cloud vendor permanent keys to their building or equipment.
- **Signet play:** An `<10 MB` Rust binary on a Raspberry Pi or industrial edge gateway lets a warehouse grant an external carrier’s autonomous truck (`did:webvh`) *"open Bay 3 once between 14:00–14:15,"* lets a homeowner cap a utility’s grid-balancing AI to *"discharge home battery down to 30% SoC, never lower,"* or bounds an external researcher’s access to lab robotics (*"reagent volume <= 50 mL, step-up if temperature > 40°C"*).

### 5. "Flight Data Recorder" for AI agent liability & cyber insurance
- **Overlooked problem:** When an autonomous agent causes financial, clinical, or operational damage, unsigned and mutable application logs leave liability disputed between model provider, agent vendor, platform operator, and account owner.
- **Signet play:** Every execution produces a cryptographically linked chain of custody: the external agent’s signed `request-proof+jwt` / `ags-request-proof+jwt` over the exact raw A2A request bytes (bound to a verifiable `did:webvh` log `version_id`), the owner’s matched `grant_version` and approval transition, and the allowlisted provider receipt—forming an auditable, insurable record for regulated industries and cyber underwriters.

### 6. Zero-password temporary human delegation ("Break-Glass" / deputy access)
- **Overlooked problem:** Covering a solo founder’s vacation or handing temporary on-call failover duty to a contractor typically involves sharing master password-manager entries or leaving forgotten temporary IAM accounts behind.
- **Signet play:** Signet is agnostic to whether the connected `did:webvh` signer is an AI agent or a trusted human deputy’s phone/CLI. Grant a co-founder or contractor *"can execute `cloudflare.failover.v1` or `stripe.refund.create.v1 <= $100` for 14 days"*—zero password sharing and zero post-vacation credential rotation.

---

## Strategic takeaway

Every scenario above shares the same architectural requirement: **keep the Signet core deterministic, tiny, headless, host-neutral, and portable**. The cleaner the A2A 1.0 + `did:webvh` wire contract and `CapabilityAdapter` seam, the wider the range of worlds—from B2B FinOps and HIPAA hospital perimeters to air-gapped government networks and Raspberry Pi edge hardware—that can adopt Signet without vendor lock-in.
