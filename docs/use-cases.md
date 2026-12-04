# Signet Use Cases & Real-World Scenarios

**Strategy & product landscape · 3 December 2026 · Cross-industry and outside-the-box applications of asymmetric delegation.** [Proposal](../README.md) · [PRFAQ](prfaq-signet/prfaq-signet.md) · [ADR-0005](decisions/0005-api-driven-headless-architecture.md) · [ADR-0006](decisions/0006-access-requests-and-task-continuation.md)

## The underlying problem: Asymmetric Delegation

Almost every existing identity and access system (OAuth 2.0, SAML, Okta, AWS IAM) was built for **trusted employees inside one perimeter** or **trusted first-party applications**. Today’s agent-auth platforms (Auth0 Token Vault, Arcade, Composio, Descope) keep custody in the *agent vendor’s* cloud, while Okta Cross App Access (XAA / MCP EMA) stops at a single enterprise identity provider.

None was designed for **Asymmetric Delegation**: letting an **untrusted, prompt-injectable, cross-organizational actor** (an outside AI agent, MCP plugin, vendor bot, CI runner, or autonomous machine) trigger **specific, bounded, irreversible real-world side effects** while the **resource owner**:
- keeps the broad credential strictly inside their own boundary (Mode A egress proxy or Mode B short-lived capabilities),
- enforces exact argument, dollar, quota, and time limits—plus one-tap `step_up` approval on sensitive edges,
- verifies cryptographic identity continuity (`did:webvh`) across organizational walls without a shared corporate IdP, and
- retains unilateral next-call revocation and cryptographic proof of who asked.

Because `signet-core` ships as a **~9.9 MB headless, single-binary Rust wallet** with SQLite, local encrypted custody, offline `--history-dir` DID mirrors, and pluggable `CustodyBackend` / `ProviderAdapter` seams, the same contract unlocks high-stakes scenarios far beyond developer demos.

> **Evidence boundary:** Today `signet-core` implements `stripe.refund.create.v1` (mock-verified locally; live Stripe Test Mode pending), `s3.object.get.v1` (live-verified locally and in shared-dev KennelAMS), `github.issue.comment.v1` (offline request-binding verified), and the host-neutral ADR-0006 access-request protocol. Additional provider adapters, OpenVTC VTA custody, Verifiable Credential presentations, and hardware BYOW enclaves are Gate 3–4 extensions.

---

## 1. Industry scenarios

### B2B (Immediate commercial & ecosystem wedge)

Where **Company A owns the account and Company B operates the agent**—no shared Okta tenant, and no willingness to hand over standing secrets:

| Scenario | Native auth failure | How Signet solves it |
|---|---|---|
| **Managed Service Providers (MSPs) & External SecOps / SRE** | Handing an MSP an over-privileged AWS IAM role or Cloudflare `Zone DNS: Edit` token creates a catastrophic supply-chain blast radius. | Client runs Signet inside their VPC. External 3 AM incident-response agent (`did:webvh`) pulls bounded S3 logs (Mode B) and updates only one Cloudflare WAF blocklist or `staging.*` DNS record (Mode A). Ending the MSP contract revokes the host/grants in one call—zero secret-rotation panic. |
| **Outsourced Support, Billing & FinOps Agencies** | Stripe restricted keys (`Refunds: Write`) and accounting tokens cannot cap refund dollar totals, daily call counts, or human-approval thresholds. | Merchant runs Signet with `stripe.refund.create.v1`: pre-flights charge currency, enforces `$50` cumulative per-charge ceiling, `auto <= $25`, `step_up > $25`, and idempotent retry recovery—without vendor servers ever touching the Stripe key. |
| **Supply Chain & Trading-Partner Automation** | Giving logistics brokers or suppliers permanent ERP/inventory service accounts creates broad lateral-movement risk across trading partners. | Manufacturer grants a partner’s `did:webvh` agent access scoped strictly to `po_id == "PO-9941"` and quantity/dollar bounds—replacing brittle EDI portals with verifiable per-partner attribution. |
| **E-Commerce Merchandising & Returns Agencies** | Shopify scopes (`write_discounts`, `write_orders`) are store-wide; one prompt injection mints a 100%-off global coupon or dumps customer PII. | Store owner caps an external agency’s agent to single-use discounts `<= 15%` on one collection, max 10/day, or order refunds under `$75`. |

### Government, defense & public sector

Cloud-hosted multi-tenant auth brokers are frequently disqualified in government and defense. Signet’s single-binary Rust footprint, offline DID mirror support (`--history-dir`), encrypted handoff, and future HSM/OpenVTC VTA custody fit air-gapped and sovereign deployments naturally:

- **Inter-Agency & Coalition "Need-to-Know" Data Sharing:** Agency A and Agency B do not share an identity provider and cannot route credentials through a third-party SaaS vault. Agency A deploys Signet in front of its object store; Agency B’s analytical agent (`did:webvh`) receives exact-object, time-boxed Mode B download links for one case folder with tamper-evident receipts and unilateral next-call cutoff.
- **Task-Order-Bound Contractor Governance:** External GovTech and defense contractors’ AI agents receive grants tied directly to task-order boundaries and expiration dates, eliminating standing contractor credential sprawl.
- **Citizen-Controlled Public Services *(Gate 3–4 BYOW + VCs)*:** A citizen grants a third-party tax or benefits-navigator agent permission to present one verifier-bound credential (Mode B via OpenVTC VTA) or submit one bounded filing (Mode A) with physical phone/hardware tap approval—never surrendering permanent government login credentials.

### Healthcare & life sciences

HIPAA’s **Minimum Necessary Standard** requires disclosing only the minimum protected health information (PHI) required for a specific task, yet EHR/FHIR OAuth tokens and imaging buckets are typically broad:

- **Prior-Authorization, Medical-Coding & RCM Vendors:** A hospital runs Signet inside its own HIPAA perimeter. For Case #8821, an external vendor’s `did:webvh` agent gets a 24-hour grant restricted strictly to `patient_id == "P-8821"` (Mode A FHIR proxy) and `s3://dicom/case-8821/*` (Mode B), never exposing the rest of the hospital’s patient population or leaking broad EHR tokens outside the firewall.
- **Clinical Trials (Pharma Sponsor ↔ CRO):** Sponsors grant external Contract Research Organization (CRO) or biostatistics agents exact blinded dataset reads or structured EDC updates with per-agent cryptographic audit receipts.
- **Patient-Directed Care Coordination *(Gate 3–4 BYOW)*:** A patient shares one specific MRI bundle or lab panel from a personal health vault with a second-opinion AI or caregiver agent for 48 hours, stopping further access with one tap.

---

## 2. Outside-the-box scenarios (overlooked problems Signet solves)

### 1. "Reverse OAuth" — Enterprise sales acceleration for AI startups
- **Overlooked problem:** Early-stage B2B AI startups routinely stall in enterprise security review because large buyers refuse to hand OAuth refresh tokens or API keys to a small startup’s cloud.
- **Signet play:** The AI startup flips the trust pitch: *"Our servers never touch your credentials. Run this ~10 MB Apache-2.0 Signet binary inside your own VPC, pair our agent’s `did:webvh`, and enforce your own dollar, resource, and step-up limits."* Signet becomes a **deal-unblocker** for AI vendors, creating natural B2B2B pull.

### 2. A "Non-Human Firewall" for local dev tools, MCP skills & CI runners
- **Overlooked problem:** Developers and CI pipelines routinely expose `~/.aws/credentials`, `NPM_TOKEN`, `GITHUB_TOKEN`, and `STRIPE_API_KEY` directly to local coding agents, third-party MCP plugins, and open-source skills. One compromised skill or prompt injection exfiltrates every secret on the machine or publishes a trojanized package.
- **Signet play:** Strip raw secrets out of `.env` and CI runner environments completely, even for *your own* local coding agents. Put credentials in a local Signet wallet: *"Coding agent can deploy to `staging` automatically, but `npm publish` or `prod` requires my 1-tap approval."* A compromised skill cannot steal a secret that does not exist in its process environment.

### 3. Rail-agnostic "Spend Governor" for agentic commerce (Fiat, x402 & Crypto)
- **Overlooked problem:** Giving an autonomous agent a raw virtual credit card or crypto private key means one prompt injection drains the entire balance in seconds.
- **Signet play:** Place Signet as a programmable spending deadbolt in front of Stripe, virtual card issuers, HTTP `x402` micropayments, LLM API billing, or crypto transaction signing—enforcing recipient allowlists, cumulative spend caps, daily ceilings, and step-up thresholds before any value moves.

### 4. Physical infrastructure, edge IoT & robotics micro-leasing *(Gate 3–4 Hardware/Edge BYOW)*
- **Overlooked problem:** As autonomous delivery robots, EV chargers, smart locks, lab automation, and edge compute nodes proliferate, physical asset owners need to grant **strangers’ autonomous machines** brief physical access without handing a cloud vendor permanent keys to their building or equipment.
- **Signet play:** A ~10 MB Rust binary on a Raspberry Pi or industrial edge gateway lets a warehouse grant an external carrier’s autonomous truck (`did:webvh`) *"open Bay 3 once between 14:00–14:15,"* lets a homeowner cap a utility’s grid-balancing AI to *"discharge home battery down to 30% SoC, never lower,"* or bounds an external researcher’s access to lab robotics (*"reagent volume <= 50 mL, step-up if temperature > 40°C"*).

### 5. "Flight Data Recorder" for AI agent liability & cyber insurance
- **Overlooked problem:** When an autonomous agent causes financial, clinical, or operational damage, unsigned and mutable application logs leave liability disputed between model provider, agent vendor, platform operator, and account owner.
- **Signet play:** Every execution produces a cryptographically linked chain of custody: the external agent’s signed `Signet-Intent` JWS (bound to a verifiable `did:webvh` log `version_id`), the owner’s matched `grant_version` and explicit `approved_at` timestamp, and the provider’s receipt (`refund_id`, `comment_id`, HTTP status)—forming an auditable, insurable record for regulated industries and cyber underwriters.

### 6. Zero-password temporary human delegation ("Break-Glass" / deputy access)
- **Overlooked problem:** Covering a solo founder’s vacation or handing temporary on-call failover duty to a contractor typically involves sharing master password-manager entries or leaving forgotten temporary IAM accounts behind.
- **Signet play:** Signet is agnostic to whether the enrolled `did:webvh` signer is an AI agent or a trusted human deputy’s phone/CLI. Grant a co-founder or contractor *"can execute `cloudflare.failover.v1` or `stripe.refund.create.v1 <= $100` for 14 days"*—zero password sharing and zero post-vacation credential rotation.

---

## Strategic takeaway

Every scenario above shares the same architectural requirement: **keep the Signet core tiny, headless, host-neutral, and portable**. The smaller the wire contract and binary footprint, the wider the range of worlds—from B2B FinOps and HIPAA hospital perimeters to air-gapped government networks and Raspberry Pi edge hardware—that can adopt Signet without vendor lock-in.
