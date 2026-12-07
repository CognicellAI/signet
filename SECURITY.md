# Security Policy

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

Because Signet acts as a cryptographic credential vault and bounded execution proxy, we ask that all potential security issues be reported privately:

1. **Preferred:** Use [GitHub Private Vulnerability Reporting](https://github.com/CognicellAI/signet/security/advisories/new) on this repository.
2. Include as much detail as possible:
   - Affected component (`signet-core`, `signet-import`, `sdk/python`, `adapters/`, or connector manifest)
   - Reproduction steps, proof-of-concept request/payload, or failing conformance case
   - Impact assessment (e.g., proof bypass, replay, SSRF, budget/grant escape, credential leak, owner API CSRF/auth bypass)

We aim to acknowledge reports within **48 hours** and provide an initial triage and remediation timeline within **5 business days**.

## Supported Versions

Signet is currently pre-1.0 (`0.2.x`). Security fixes are applied to `main` and cut in the latest minor/patch release.

| Version | Supported |
| --- | --- |
| `0.2.x` (`main`) | Yes |
| `< 0.2.0` | No |

## Security Boundaries & Threat Model

When evaluating or reporting issues, please note Signet's documented trust boundaries (`delegated-use.md`, `docs/contracts/a2a-v1.md`, and `docs/architecture/core-engine.md`):

- **In scope:** Proof verification (`RFC 9421` + `RFC 9530`, `request-proof+jwt`), `did:webvh` log validation and pre-rotation, replay protection (`jti` / `nonce`), `(iss, request_id)` idempotency and atomic grant/budget enforcement, browser Connect origin/CSRF protections, Owner API loopback/token/Host enforcement, SSRF protection in `EgressClient`, credential zeroization, and telemetry secret redaction.
- **Out of scope:** Compromise of the host OS/root user running `signet-core`, physical memory extraction on an unlocked wallet process, or actions performed by an upstream provider outside the limits of an already-issued `TargetEnforced` cryptographic capability (such as a valid presigned URL used before its TTL expires).
