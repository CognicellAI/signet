# Signet · Executive Explainer & Demo Walkthrough — Storylines

**One thing to understand & remember:** You can let an outside AI agent do one exact job on your account—without ever giving it your API key—and stop the next call with one click.

**Worked spine (real data from repo & live demo):** Bob’s external P-256 `did:webvh` agent (`0 AWS keys`) asks Alice’s Signet wallet for `alice-vault/q4-board-report.txt` → Alice narrows `limit` from `2` to `1` and approves → Bob receives a 60s SigV4 link and reads the `$14.2M ARR` board summary → Bob tries `payroll-2026.txt` (blocked `HTTP 403` by Signet and `SignatureDoesNotMatch` by S3) and Alice revokes.

---

## Storyline A · "The Two Sides of the Wall" *(Recommended — clearest executive intuition + real product walkthrough)*

- **Device & form:** *One object across two worlds* + *Object-to-object chain* (camera travels across the trust boundary following `q4-board-report.txt` from Bob’s untrusted request into Alice’s sealed wallet, out to S3, and slamming shut on `payroll-2026.txt`).
- **What the viewer sees & feels:** Opens on a real executive dilemma—an outside partner’s AI agent needs one confidential file, and handing over an AWS key exposes the whole vault. The camera follows one real request (`alice-vault/q4-board-report.txt`) across the actual Signet split-screen demo UI: pairing with zero grants, Alice narrowing `2` calls down to `1`, the 60-second SigV4 download landing, and `payroll-2026.txt` getting stopped cold (`403`) before the ~9.9 MB Rust deadbolt closes.
- **First 2 seconds:** Frame 0 shows `payroll-2026.txt` ($412,500/mo) sitting right beside `q4-board-report.txt` inside `alice-vault` while an outside cursor reaches for an `AWS_SECRET_ACCESS_KEY`—and a hard red cut snaps the key away.
- **Beats:** `Hook (the vault & the raw-key trap) → Tension (vendor vaults & corporate IdPs stop at the org wall) → Reveal ("Signet: your portable credential deadbolt") → Walkthrough (Pair 0 grants → Request q4-board-report.txt → Narrow 2→1 & Approve → 60s SigV4 read) → Payoff (Prompt-inject & URL tamper on payroll-2026.txt slammed shut 403 + Revoke) → End card (Keep your secrets. Bound every action. Move hosts anytime — Apache-2.0 Rust)`.
- **Look:** Crisp architectural slate ground (`#f5f5f5` / `#ffffff`) with deep slate ink (`#2d3142`), Signet burnt-terracotta owner boundary (`#bf4520`), cobalt external-agent accents (`#2e5aa8`), `Instrument Serif` display titles + `Geist` / `Geist Mono` from Signet’s actual C4 & live demo screens.
- **Sound:** Tense, restrained minimal pulse (~112 BPM) held low during the raw-key risk; opens cleanly when Alice’s Signet boundary locks into place; crisp mechanical clicks on `Pair`, `Approve`, and `403` deadbolt slam; drops cleanly on the end card.

---

## Storyline B · "The $50 Deadbolt" *(Executive numbers & blast-radius first, demo proof second)*

- **Device & form:** *A number lands* + *One frame that rebuilds* (a single live ledger/console continuously morphs from a $500,000 prompt-injection exposure into Signet’s 4-step verification pipeline and into the live Bob ↔ Alice S3 walkthrough).
- **What the viewer sees & feels:** Leads with the executive gut-punch from the pitch—native keys are all-or-nothing ($500,000 refund / full-bucket exposure), then physically rebuilds that danger into Signet’s Mode A (proxied calls like Stripe) and Mode B (60s capabilities like S3) before zooming directly into the live Bob ↔ Alice S3 demo to prove every claim in real software. Feels crisp, analytical, and CISO-ready.
- **First 2 seconds:** Giant kinetic figure `$500,000 EXPOSED` stamped over a single leaked key, immediately clamped down by a mechanical shutter to `$50 CAPPED · 0 KEYS SHARED`.
- **Beats:** `Hook ($500k blast radius vs $50 cap) → Asymmetric Delegation diagram growing 1 part per beat (External did:webvh → Signet 4-step deadbolt → Mode A & Mode B) → Live Demo Proof (Bob pairs → requests q4-board-report.txt → Alice narrows & approves → 403 block on payroll-2026.txt) → End card (9.9 MB single-binary Rust · Zero cloud lock-in)`.
- **Look:** High-contrast editorial warm alabaster (`#f4f1ec`) and charcoal (`#1e222d`) with sharp terracotta (`#bf4520`) rules and oversized tabular numerals (`Instrument Serif` + `Geist Mono`).
- **Sound:** Ticking precision clockwork percussion (~120 BPM) that locks into a warm, confident bass groove the moment the `Approve` grant lands, punctuated by a single low riser/impact on the `403` boundary block.

---

## Storyline C · "Inside the Signed Envelope" *(Bold choice — diegetic camera flight inside the cryptographic packet)*

- **Device & form:** *The object is the explanation* + *Endless zoom* (we start inside the finished `$14.2M ARR` board summary on Bob’s screen, then pull back / zoom through the live `ES256` JWS envelope, `did:webvh` log pin, SQLite `UNIQUE(agent, jti)` gate, and SigV4 HMAC check).
- **What the viewer sees & feels:** Opens *result-first*—Bob’s external AI agent already has the exact Q4 board numbers on screen while holding **zero** AWS keys—asking *"How did an untrusted agent read this without a key?"* Camera dives from the live split-screen GUI into the actual decoded `Signet-Intent` JWS inspector drawer, watching a valid packet pass every gate while a replayed/tampered `payroll-2026.txt` packet shatters at the gate.
- **First 2 seconds:** Close-up on Bob’s dark terminal output (`Revenue ARR: $14.2M · AWS Keys Held: 0`)—camera pulls back sharply to reveal Alice’s wallet sitting across a locked boundary wall.
- **Beats:** `Result-first hook (file read with 0 keys) → Zoom into Bob's P-256 did:webvh pairing & JIT request → Alice's SSE prompt & limit narrowing → Flight through the real ES256 JWS & SigV4 URL → Tamper & replay rejected live → Pull out to the 3-horizon vision (Cloud · Edge · Hardware BYOW)`.
- **Look:** Deep slate inspection stage (`#1f2430`, matching the demo’s real JWS inspector drawer) contrasting against bright paper-white Alice approval cards (`#ffffff`) and terracotta security seals (`#bf4520`).
- **Sound:** Deep sub-bass synth bed (~105 BPM) with tactile mechanical lock tumblers clicking into alignment on each verified field (`did:webvh`, `aud`, `jti`, `SigV4`), cutting to crisp silence on the final tagline.
