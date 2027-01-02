# Signed decisions over an untrusted bridge

[Goal](../goals/untrusted-bridges-and-signed-decisions.md) · [Design](../proposals/untrusted-bridges-and-signed-decisions.md) · [Executable examples](../../tests/support/bridge.rs)

The wallet enforces authority. An enrolled key supplies consent. A bridge can observe limited metadata, withhold messages and deliver signed instructions. Treat every displayed field outside a verified wallet signature as untrusted. A compromised web page can lie about a prompt even when the authenticator works.

## Installation and isolation

1. Stop the wallet and make an encrypted backup. The first open adds [bridge tables](../../migrations/002_bridge.sql) to schema 21 in a transaction. Older incompatible databases remain refused. Avoid downgrading an enrolled wallet. Older exporters cannot scrub bridge state. On rollback fence the old instance, restore the safe backup and review grants and keys before enabling use.
2. On Linux keep the owner listener in the private wallet directory. Use [the isolated bridge socket](../decisions/0025-local-unix-socket-transports.md#linux-setup) for the relay. Run the bridge under a separate unprivileged OS user with no wallet group, inherited secrets, shared writable executable, process inspection privileges or wallet volume. Keep the wallet directory mode 0700 and secrets 0600. Share only the dedicated socket directory with a local worker. As the bridge user, verify that the wallet path cannot be traversed and reads of owner.token, wallet.age, policy.sqlite, signing keys and configuration fail. Stop deployment if any read succeeds.
3. Use the local session to prepare enrollment and transport issuance. On a protected wallet the owner signs each change separately. Deliver only the latter to the bridge through its private secret store. Existing integrations configured with owner.token remain privileged. Rotate by issuing a replacement, switching clients and revoking the old token. Verify the old token returns 401 and the replacement cannot access accounts.
4. Pin the wallet SCID and validated DID history independently at enrollment. Keep the approver private key off the relay. On disconnect revoke its token locally. Revoke the approver separately if consent authority should end. Already signed instructions can be carried by another authorized relay until they expire.

## Local API

All paths below use /api/v1 with one Authorization bearer and JSON bodies. Host and browser protections apply to both roles. The isolated socket accepts only a live bridge token. The private owner listener retains scoped bridge compatibility for development.

| Owner only | Behavior |
|---|---|
| POST /bridge-tokens | Send `{"label":"finance relay"}`. Copy the returned token once. Only a digest is stored. |
| GET /bridge-tokens · DELETE /bridge-tokens/{token_id} | List metadata or withdraw transport access. Open streams recheck access before each event. |
| POST /approvers · GET /approvers · DELETE /approvers/{approver_id} | Enroll, list or revoke immutable key records. Use a new ID for each replacement. |

Use the enrollment JSON in the [proposal](../proposals/untrusted-bridges-and-signed-decisions.md). Only approve, deny and revoke are valid actions. Scope is null or absent. The key is wallet-wide for its listed actions. The ID local is reserved.

| Bridge read | Projected fields |
|---|---|
| GET /wallet | wallet_did, wallet_scid, wallet_version_id, wallet_epoch, status |
| GET /agents | agent_did, app_origin, account_label, connected_at for connected active agents |
| GET /grants | grant_id, grant_version, agent_did, op, target_summary (digest), limit_calls, used_calls, budget_max, used_budget, budget_unit, expires_at, revoked_at, artifact_exposure_until |
| GET /tasks and /tasks/{id} | task_id, state, action, op, grant_id, agent_did, request_digest, approval_current, approval_summary, approval_request_jws, outcome_unknown, created_at, expires_at |
| GET /events | kind, task_id, grant_id, state, op, agent_did. Refresh snapshots after reconnecting. |
| GET /events/decisions | decisions from the newest 32 in-memory policy events. Each row contains seq, occurred_at, request_ref, decision_ref, grant_id, grant_revision, task_id, stage, verdict and cause. |
| GET /events/recent | seq, kind, task_id, grant_id, occurred_at, outcome |

The signed review and summary can disclose operation-specific business facts. Treat labels, target digests and identifiers as sensitive even when the worker omits them from its reports. A worker may read the entire projection. Revocation stops subsequent access but cannot recall disclosures.

Administrative routes deny bridge access by default. Never forward a local owner response. Task artifacts, raw arguments, account handles, provider errors and bearer URLs stay out of bridge responses.

## Signing and delivery

1. Read the pending task. Signet issues a compact `signet.approval.request.v1` JWS on demand. The same live review retains its random 32-byte challenge. A review expires at the earlier of five minutes and task expiry. Refresh after expiry. A changed policy, grant or identity can invalidate the task. Only standing Stripe refund and S3 GET invocations have explicit remote display fields in this version. Other operations and new grants require local review because generic adapter summaries can include free text and complete argument objects.
2. Validate DID continuity and verify the protected type, key, algorithm and JWS signature against the current authenticated DID document. Match wallet, task, grant, caller, request digest and expiry. Recompute summary_sha256 over the signed approval_summary using Signet’s sorted compact JSON and lowercase SHA-256 hex. Render those signed fields in an independent client. Refuse a mismatch.
3. Construct the exact DecisionEnvelope from the proposal. Use a fresh jti and a lifetime of at most 300 seconds ending no later than the review. Future issuance skew is limited to 30 seconds. POST to /tasks/{id}/approve or /tasks/{id}/deny. No overrides are accepted. Revocation uses /grants/{id}/revoke and the proposal’s RevocationEnvelope **plus wallet_epoch from /wallet**. Confirm the grant independently before signing. The epoch fences queued revocations across same-DID moves where there is no pending task challenge.
4. For Ed25519 send `{"jws":"<compact JWS>"}`. The protected header uses EdDSA, kid equal to approver_id and typ equal to the envelope type. Sign the original encoded header and payload. Use unpadded base64url throughout.
5. For WebAuthn enroll profile webauthn with public_key_cose (base64url canonical five-field EC2 ES256 P-256 key), rp_id, origins (exact HTTPS origins) and require_uv (defaults true). Send envelope as an object alongside client_data_json, authenticator_data and signature as base64url strings. The challenge is SHA-256 of the canonical envelope bytes. This restricted [WebAuthn assertion profile](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion) requires user presence, checks RP and origin, accepts 37-byte authenticator data and DER signatures, and excludes frames and extensions. Owner enrollment pins a previously established key. Registration, attestation and clone detection are outside this API.

## Evidence and recovery

Verify the original receipt JWS against the wallet history at wallet_version_id with type signet.decision.receipt.v1. Match SCID, action, approver, decision_jti, canonical decision_sha256 and grant or task, review and request digest. A local decision uses actor local and no external envelope digest. Owner task mutations add receipt to the returned task. GET /tasks/{id} can recover an already sealed receipt locally. Revocation now returns status, grant_id, revoked_at, artifact_exposure_until and receipt. Update clients expecting the old revoked field.

The writer records the command identity with the transition before dispatch. The wallet seals the terminal observation separately. Startup completes interrupted receipts after resolving unfinished dispatches. Local task evidence is available before any relay retry. Retry the identical authenticated envelope within 24 hours to recover the original receipt, including after restart. A revoked approver cannot use this path. A conflicting reuse returns 409 replayed_jti_mismatch. Retry 409 decision_in_progress later. A new revocation returns revoked or already_revoked. An unknown grant returns 404 unknown_grant. The wallet purges expired recovery records. Archive signed evidence separately.

A receipt proves a wallet observation. Reconcile outcome_unknown with the provider before a new request. Revocation stops new uses and cannot recall outstanding capabilities. Backup and handoff retain enrolled keys and bounded receipts, discard bridge tokens and reviews, and require new transport credentials. Ordinary restore revokes grants. Planned handoff fences the source and preserves usage. Verify historical receipts against the matching verified log prefix after a key change.

Run `cargo test --locked --all-features --test wallet policies::bridge` and the existing portability and collector tests before connecting a coordinator.

## Protected wallets

Start with a disposable directory. Run the first command on a trusted signing device. Transfer only the signed public document to the wallet host. Use a different private key from the wallet DID, caller and task approver keys.

```sh
signet wallet generate-owner-key --private-out owner-private.jwk --public-out owner-public.json
signet --dir ./wallet wallet create --address https://wallet.example.org --owner-key owner-public.json
signet --dir ./wallet wallet start
```

Check the wallet DID and key fingerprint. The public document includes a possession proof over the enrollment type and key. This proves control when the document was generated. Authenticate its source separately. The enrolled signer must remain inaccessible to anyone who can read the session token. On a trusted CLI host, pass `--owner-sign-key` explicitly for the action being reviewed. Do not export a signing key path into an agent environment.

In the local companion, review the action, choose **Protected wallet**, then **Prepare challenge**. For a grant or policy use the authorization review. Transfer the challenge to the signing device and sign the reviewed challenge file.

```sh
signet wallet sign-consent --key owner-private.jwk --challenge challenge.json
```

Return the proof to the original form and submit once. A digest cannot explain a change. Use a trusted review client and decline any challenge whose source or contents you cannot independently establish. The companion currently relies on the review displayed on that client. It has no built-in passkey registration ceremony.

| Operation | Contract |
|---|---|
| Administrative change | POST /api/v1/owner/challenge with action and exact input. Return the proof in X-Signet-Owner-Proof on the mutation. The wallet binds action, input digest, prior state, SCID, generation, challenge and expiry. |
| Prepared grant or policy | Sign the authorization_challenge from prepare with the exact acknowledgements. Return proof in the confirmation body. |
| Pending task | Use the signed task review for an existing grant when available. Only the owner can approve JIT or grant creation. A delegated approver cannot change limits. |
| Retry | Preserve the exact signed decision. Reuse with altered input fails. One-time secrets are omitted from stored receipts. If bridge token delivery was lost, revoke it before issuing another. |

Stop the wallet and back it up before recovery. Existing wallets without an explicit protection decision also require this step. Use a new public document and the existing wallet passphrase.

```sh
signet --dir ./wallet wallet reset-owner --owner-key replacement-public.json --yes
```

Recovery invalidates grants, approvers, bridge tokens, pending reviews and listings. Inspect the exposure deadline for already issued capabilities. Re-establish only the access still needed. Restoring an entire older snapshot can restore earlier authority. Keep old instances fenced.

For a disposable test only, choose `--unprotected` at creation. That session can change authority without signing. The independent `--development` option controls example pack admission.


### Investigation window

A bridge holder may correlate policy evaluations within the current wallet process. References rotate on restart. Each evaluation has a separate decision reference. A repeated request reference groups evaluations of the same canonical request, including retries. A task ID on reevaluation links the observed approval path to the task. Never infer consent or a provider effect from this observation.

Local and external stages can disagree. Budget exhaustion, revocation and a policy veto have separate wallet-assigned causes (`budget`, `revoked`, `policy`). Other causes are null. Policy annotations cannot set this field. Omitted evaluations, lost events and telemetry retention limits make this an incomplete window. Keep raw arguments, digests, private reason text and caller request IDs local. Existing bridge tokens can read this additional metadata. Revoke unwanted access before upgrading.
