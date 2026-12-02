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
| Governed live MCP | A real KennelAMS A2A caller requested a single S3 GET. Cognition used the bound MCP route, AGS admitted and signed the call, and Signet issued a 60-second SigV4 URL. The requesting host redeemed it against disposable MinIO and verified the exact object bytes. After the owner revoked the wallet grant, a fresh A2A request reached the tool and returned a wallet denial. |

## Shared-dev evidence

- **Route authorization.** Cognition initially rejected configuration projection with HTTP 403. Keeping the released image, we temporarily added two entries for the same internal gateway URI, organization, tenant and agent. One selected discovery at grant version 0. The other selected the active A2A client at version 1. KennelAMS then reconciled the configuration and reported the binding ready with a successful use at 13:59:07 UTC.
- **Two authorization decisions.** AGS recorded two receipts for `s3.object.get.v1`, two allowed action decisions and two action results. Signet recorded exactly one `capability_issued` for the enrolled DID and grant. The first A2A artifact yielded the expected object. The second call, after owner revocation, yielded a wallet denial and zero additional capabilities.
- **Deployment coverage.** The test used the real dev A2A gateway through a loopback port-forward, released Cognition, temporary AGS builds and a temporary HTTPS tunnel to Signet. The owner interface stayed on loopback. We applied the integration branch’s signing profile to the disposable gateway backend and policy directly. Automatic projection by a deployed KennelAMS controller remains a release check. Its projection code has branch-level tests.
- **A2A response handling.** Cognition returned the URL in four consecutive text parts of one artifact. The acceptance runner now joins those parts, checks the exact destination and signature lifetime, and compares the downloaded digest. Regression cases cover multipart output, artifact boundaries and excluding caller history.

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

Cognition and both AGS deployments returned to their original pod templates with one ready replica each. We compared the original Cognition route secret against its pre-run checksum. The temporary route secrets, signing configuration, gateway resources, tunnel, wallet process and MinIO namespace were removed. KennelAMS completed agent deletion and revocation of all three disposable callers. The owner account, its organization’s identity assignment and the fixture OAuth client were disabled. The empty product workspace, its organization-scoped AGS administrator assignment for the platform operator, and lifecycle audit history remain in dev.

## Repeat the live Kennel check

1. Use a disposable dev agent whose instructions permit tools. Resolve its DID from the Agent Card, authorize the wallet-specific enrollment challenge, enroll it, remove the temporary enrollment authority, then create an exact S3 grant in Signet.
2. Create the disposable A2A client before binding the tool. Poll client status until active. KennelAMS reveals its secret once, so preserve that reveal for the token exchange. Create the remote MCP Connection, authorize the exact gateway URI for the agent’s discovery and active caller scopes in Cognition, and then bind the S3 tool. Check configuration reconciliation before sending an A2A request.
3. Configure the reconciler's `AGS_INTENT_MCP_PROFILES` with agent, connection ID, configuration version, normalized endpoint, native tool, and profile name. Configure AGS Management with that profile, the exact live gateway binding revision, wallet DID and owner grant ID. Enforcement and Management share the private admission key. The processor uses the private admitted-intent signer. [Decision and trust boundaries](../decisions/0002-first-kennelams-mcp-integration.md)
4. With a short-lived A2A access token in `SIGNET_A2A_BEARER`, invoke `python3 scripts/accept-kennel.py --agent-url "$A2A_ENDPOINT" --object-url "$EXACT_S3_OBJECT_URL" --bucket "$BUCKET" --key "$KEY" --sha256 "$EXPECTED_SHA256"`. Supply the unsigned object URL and a known non-sensitive fixture. The command validates the returned destination and TTL, reads the object, and compares its digest.
5. Confirm the wallet recorded capability issuance and AGS recorded the admitted tool attempt. Revoke the disposable grant, A2A caller and binding, remove the disposable connection, and restore temporary rollout configuration. A provider read-back proves redemption. Issuance alone proves only that the wallet minted the capability.

Hosted release admission, hardware custody, OpenVTC VTA, community WASM adapters, and cross-domain DID rotation are subsequent gates. Gate 2 uses software keys and compiled adapters.
