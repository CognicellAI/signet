# Signet North Star Narrative

> **Give untrusted machines narrow, revocable power to act—while keeping custody, physics, and the kill switch permanently in the hands of the owner.**


A recurring job can stay authorized until the owner revokes it. Start with one call and one hour. Only the owner can remove a call, time or metered budget ceiling, with separate consent for each. Every use still passes through the same identity, scope, Cedar and accounting checks. Revocation stops new actions. It cannot recall a previously issued, short-lived capability.

---

## The narrative

The web’s identity stack was built for **symmetric trust**: people using software inside boundaries they already share. Autonomous agents break that world. Now outside, hijackable machines—operated by someone else—need to take real, irreversible actions on accounts *you* own.

Signet is built on one simple law: **whoever bears the blast radius must hold the lock.**

Instead of handing an outside agent a standing key and hoping it behaves, Signet gives the account owner a small, portable, deterministic lock of their own. Your credentials never leave your possession. Every request is bound to its exact bytes, checked against hard scope and budget ceilings, paused for your approval on sensitive edges, and stripped of unlisted data on return. Even if the calling agent is completely hijacked, nothing outside the lock can happen—and you can shut it off in one call, or pick up your lock and move it anywhere, without asking anyone’s permission.

---

## The five first-principles axioms

1. **Authentication no longer implies benign intent.**
   An authentic caller can be prompt-injected, looping, buggy, or compromised on any single request. Every individual side effect must be bounded independently of how much you trust the caller.

2. **Authority cannot be narrowed after releasing a broad secret.**
   Once a coarse API key or OAuth refresh token leaves your boundary, limits become promises instead of physics. There are only two mathematically sound ways to delegate a narrow action:
   - **Execute it inside the owner’s boundary** and return only the allowlisted result (required for coarse-credential APIs), or
   - **Mint a short-lived, self-enforcing cryptographic artifact** whose limits the downstream target verifies mathematically (possible for capability-native targets).

3. **Custody must live with the party who bears the blast radius.**
   When Party A owns the account and Party B operates the agent, there is no shared corporate identity provider and risk is asymmetric: Party A pays the bill, suffers the breach, and answers to the regulator. Letting Party B or a third-party cloud vault hold Party A’s credentials separates risk from control. The lock must sit under the resource owner’s unilateral custody.

4. **Irreversible side effects require a deterministic, singular, fail-closed lock.**
   You cannot un-send money, un-publish a package, or un-leak customer data. Probabilistic checks fail against adversarial input; concurrent uncoordinated copies of a lock allow quota and budget double-spending; returning raw provider responses leaks data silently. The lock must be 100% deterministic, single-writer (one active holder at a time, like a physical key), atomically metered before dispatch, and strictly filtering on the way out.

5. **Authority you cannot move is authority you only rent.**
   If changing servers, clouds, or domains breaks your identity, drops your revocations, or forces every peer to re-trust you from scratch, the host owns your trust root—not you. Ownership requires a tiny, self-certifying root of trust that moves with its owner intact.

---

## First-principles litmus test

Judge any feature, adapter, gateway, or product built around Signet against three questions:

1. **If the calling agent is 100% hijacked right now, does the worst-case damage stay strictly inside what the owner saw and approved?**
2. **Does any third party—agent vendor, cloud host, gateway, or UI—gain a standing secret or the ability to widen authority?**
3. **Can the owner revoke access on the very next call, or move their entire lock to a new machine or domain tomorrow, without losing continuity or revocations?**
