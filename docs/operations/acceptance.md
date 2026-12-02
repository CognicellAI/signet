# Signet MVP acceptance · 2 December 2026

The development milestone exercises one owner-operated software wallet, two signature algorithms, two provider modes and two agent hosts. The wallet and the Kennel integration are versioned independently. [Goal](../goals/mvp.md) · [Runbook](mvp.md) · [Wire profile](../contracts/mvp-v1.md)

| Check | Observed evidence |
|---|---|
| Standalone host | The P-256 CLI signer enrolled using a fresh nonce. The real MCP client initialized, discovered tools, sent a signed S3 call, and redeemed the resulting SigV4 URL against disposable MinIO. The returned bytes matched. A changed object key received HTTP 403. Replaying the proof and using a revoked grant both failed. |
| Interoperability | Rust validated published Ed25519 and ES256 Compact JWS fixtures and altered audience, operation, arguments, time and signature cases. Python cryptography independently verified both signatures against the corresponding DID authentication keys. |
| Grant and approval | Rust integration tests checked a sibling agent, target substitution, expiration, an exhausted allowance, concurrent submission of the same nonce, approval gating, revocation while pending, and persistence after reopening SQLite. |
| Portability | The same software-wallet identity moved from native macOS to the arm64 Linux image. The source refused to serve after handoff. The destination rejected the revoked grant and used intent, accepted the active grant and returned a redeemable capability. Disaster recovery invalidated imported active grants. |
| Mode A GitHub | Offline request validation checked the exact origin, method, issue, credential header and body. The owner deferred the live issue comment. |
| AGS | The management lifecycle test signed a committed admission with the actual managed software key and verified the signature against the published DID document. Tampering, expired admissions, revision mismatch and duplicate issuance failed. The workspace suite reported 184 passed and two ignored. |
| KennelAMS | The controller build and 17 targeted gateway and admission tests passed. In shared dev, Signet verified real AGS enrollment proofs from a previous fixture and a newly provisioned tool-enabled agent. The disposable connection and A2A client were created through the product APIs. |
| AGS through released Agentgateway | An isolated Agentgateway 1.4.0 called the production AGS outbound processor. Enforcement committed its allow, Management signed with the enrolled agent’s custody key, and the gateway forwarded the proof to Signet. MinIO returned the expected bytes. Changed arguments and revocation were denied after signing, direct replay failed at the wallet, and stopping the signer prevented dispatch. SQLite recorded exactly one issued capability. |
| Governed live MCP | The shared Cognition deployment returned 403 when the controller projected the new MCP route. Its deployment configuration requires explicit grants for the discovery and client scopes. The shared-dev A2A-to-wallet call is pending approval for a temporary Cognition configuration rollout. |

The isolated test used a configured gateway binding with a disposable organization, tenant, and agent. The shared-dev check additionally exercises Cognition’s workload token and KennelAMS’s live binding lookup on each invocation.

The arm64 release executable measured 33,620,408 bytes in the local OCI image. The image measured 182,215,214 bytes uncompressed. The build uses the pinned Cargo lockfile and bundles the TLS CA file.

## Integration revisions

| Repository | Local branch | Implementation |
|---|---|---|
| KennelAMS | `codex/signet-mvp` | `8789c629042b2e43246e3a0b6838115c23335b21` |
| Agent Governance System | `codex/signet-mvp` | `a407ed1978bcd64b6bde9e857e1d6a49b04ffd2d` |
| Cognition | Shared dev release `v0.17.3` | Image digest `sha256:6e79e153f6095432032688cff1a247a2a7f5741dd74b3c5c3696e55e4996b9b6`. The wallet uses the existing runtime MCP transport. |

## Repeat the local gateway check

Use the AGS checkout at the revision above, a Signet checkout, the AWS CLI, uv and Docker Desktop with host services reachable through `host.docker.internal`. Set `AGS_CHECKOUT` to the AGS checkout’s absolute path. The runner uses ephemeral keys, a new wallet and disposable MinIO storage. It binds published ports to loopback and removes its temporary containers and state.

```sh
cargo build --locked
cargo build --locked --manifest-path "$AGS_CHECKOUT/Cargo.toml" -p ags-enforcement
cargo build --locked --manifest-path "$AGS_CHECKOUT/Cargo.toml" -p ags-management --example wallet_interop_fixture
uv run scripts/accept-ags.py --ags-checkout "$AGS_CHECKOUT"
```

The runner pins the tested Agentgateway and MinIO images by digest. If MinIO is available only from a local cache or an internal registry, supply its image reference via `--storage-image`. To verify the captured AGS signature without Docker, run `cargo test --locked public_wire_vectors` and `python3 scripts/verify-wire.py`. The public vector contains a disposable synthetic identity, its history, the captured Compact JWS and the verification time. [AGS signature fixture](../../tests/fixtures/ags-intent-v1.json)

## Dev cleanup

Both AGS Deployments returned to their original pod templates and each reported one ready replica. The scoped gateway resources and temporary AGS configuration were removed. The controller completed deletion of the disposable agent and revocation of its A2A client. The disposable dev owner and its workspace’s identity assignment were disabled. The fixture OAuth client was verified disabled after each login. The tunnel and local wallet stopped, and the MinIO test namespace was deleted. The Cognition deployment kept its original configuration. An empty product workspace and its lifecycle audit records remain in dev.

## Repeat the live Kennel check

1. Use a disposable dev agent whose instructions permit tools. Resolve its DID from the Agent Card, authorize the wallet-specific enrollment challenge, enroll it, remove the temporary enrollment authority, then create an exact S3 grant in Signet.
2. Establish the KennelAMS remote MCP Connection and bind its S3 tool. Configure Cognition's existing deployment grant for the exact gateway URI and the agent's discovery and active caller scopes. Verify binding readiness and scoped tool discovery.
3. Configure the reconciler's `AGS_INTENT_MCP_PROFILES` with agent, connection ID, configuration version, normalized endpoint, native tool, and profile name. Configure AGS Management with that profile, the exact live gateway binding revision, wallet DID and owner grant ID. Enforcement and Management share the private admission key. The processor uses the private admitted-intent signer. [Decision and trust boundaries](../decisions/0002-first-kennelams-mcp-integration.md)
4. With a short-lived A2A access token in `SIGNET_A2A_BEARER`, invoke `python3 scripts/accept-kennel.py --agent-url "$A2A_ENDPOINT" --object-url "$EXACT_S3_OBJECT_URL" --bucket "$BUCKET" --key "$KEY" --sha256 "$EXPECTED_SHA256"`. Supply the unsigned object URL and a known non-sensitive fixture. The command validates the returned destination and TTL, reads the object, and compares its digest.
5. Confirm the wallet recorded capability issuance and AGS recorded the admitted tool attempt. Revoke the disposable grant, A2A caller and binding, remove the disposable connection, and restore temporary rollout configuration. A provider read-back proves redemption. Issuance alone proves only that the wallet minted the capability.

Hosted release admission, hardware custody, OpenVTC VTA, community WASM adapters, and cross-domain DID rotation are subsequent gates. Gate 2 uses software keys and compiled adapters.
