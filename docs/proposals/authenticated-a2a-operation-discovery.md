# Authenticated operation discovery over A2A

**Status** — Proposed for Signet · 5 December 2026

**Audience** — Wallet implementers, connector authors, and agent-host developers

## Decision requested

Let a paired agent fetch a wallet-signed, caller-specific catalog using the standard A2A 1.0 `GetExtendedAgentCard` method. Add one optional Signet extension carrying the schemas needed to request a grant and invoke a visible operation. Alice controls which operations Bob can discover. The wallet decides whether a particular invocation is allowed when it receives the signed arguments. [A2A 1.0 specification, §§3.1 and 9.4](https://a2a-protocol.org/v1.0.0/specification/)

## Why Bob needs this

Bob’s discovery question is **“What can I ask this wallet to do, and what inputs do I need to provide?”** Today, Signet’s default public card advertises the grant-request skill. Full visibility also advertises registered operation names and descriptions. Today the app supplies the operation and its inputs. The proposed personalized catalog would let Bob learn the operation and its input requirements from the selected wallet. [Current wire contract](../contracts/a2a-v1.md) · [Current card builder](../../src/runtime.rs)

Suppose Alice says, “Bob, get my weekly report.” The wallet might tell Bob that he can request a file read by supplying a file name. That entry describes the action. It reveals neither the names nor the contents of Alice’s files. If the task already identifies the report file, Bob uses that name. If the wallet also offers a listing operation, Bob can request it to identify the report. If the file remains ambiguous, he asks Alice which one she means. When Bob submits the signed read request for that file, Signet checks Alice’s current grant and any required approval before contacting the provider. Discovery itself requires an active pairing, creates no grant, and consumes no grant quota. [Delegated-use contract](../../delegated-use.md)

## Which operations Bob can discover

The public card advertises extended-card support and the discovery extension URI. Existing minimal and full public-card settings retain their documented meanings. Owners who want private operation names use minimal public visibility.

For a caller with a verified proof and an active pairing, compute the catalog from installed operations satisfying either of these conditions:

- Alice explicitly made the operation discoverable to this paired agent. Exposing its schema lets Bob ask for access before any grant exists. An owner can select operations at pairing or later through the authenticated owner surface.
- An active standing grant for this wallet and caller covers the operation. A grant bound to a signing key is visible through this rule only to that key. An expired, revoked, or exhausted grant alone does not expose the operation.

Default the explicit list to empty, including for existing pairings. Connecting creates zero grants. Removing an explicit listing stops that route to discovery. Revoking a grant stops authority to use it. The existing authorization rules still apply to operations a host already knows by name. A newly installed connector or a new tool at the provider never automatically expands a private listing.

## Proposed wire exchange

1. Bob’s app verifies the selected wallet’s public card against its DID history. It finds `capabilities.extendedAgentCard` and the optional extension `urn:signet:operation-discovery:v1`.
2. Bob sends this JSON-RPC request to the advertised A2A endpoint. He supplies the existing content-bound request proof with his DID as issuer, the selected wallet DID as audience, and a fresh nonce. He requests the extension through the A2A extensions header. Caller identity comes from the verified proof.
3. Signet returns an A2A `AgentCard` in `result`. It signs the personalized card using its existing card-signing mechanism. Bob verifies that signature and the wallet and caller bindings before exposing any operation to the model.

```json
{"jsonrpc":"2.0","id":"discover-1","method":"GetExtendedAgentCard","params":{}}
```

The following is the proposed extension entry inside the returned card. The record-read operation and shortened DIDs illustrate the shape.

```json
{
  "uri": "urn:signet:operation-discovery:v1",
  "required": false,
  "params": {
    "wallet_did": "did:webvh:…:alice.example",
    "agent_did": "did:webvh:…:bob.example",
    "operations": [{
      "op": "example.record.read.v1",
      "description": "Read one record by ID.",
      "input_schema": {
        "type": "object", "additionalProperties": false,
        "properties": {"record_id": {"type": "integer", "minimum": 1}},
        "required": ["record_id"]
      },
      "grant_target_schema": {
        "type": "object", "additionalProperties": false,
        "properties": {"record_id": {"type": "integer", "minimum": 1}},
        "required": ["record_id"]
      },
      "access_hint": "approval_required"
    }]
  }
}
```

| Hint | What Bob can infer | Next action |
|---|---|---|
| `approval_required` | Bob can see how to request this operation. No usable standing grant was found for the caller at discovery time. | Use the target schema to build a signed `request_grant`, or send an invocation with an explicit just-in-time approval request. |
| `grant_present` | At least one standing grant is a candidate. Target, spend, call count, expiry and step-up can still change the decision. | Send a signed `invoke` with the input schema. Signet can resolve a matching grant or use an explicit grant ID Bob already holds. |

For the example above, Bob supplies `{"record_id":42}` as the grant target and later as the invocation arguments. Other operations can have different schemas for these two steps. A valid request may complete, pause for Alice’s approval, or be denied. The host must handle all three outcomes. A host that does not understand the optional extension can continue using its preconfigured operation contracts.

## Trust, privacy, and cost

- Use the existing request-proof, connection and replay checks. Return a generic authorization error to an unpaired or disconnected caller. An authorized caller with zero visible operations receives an empty list.
- Use one caller-filtered snapshot for both the extended card’s skills and its schema entries. Export only reviewed agent-facing descriptions and schema fields. Schemas can contain private constants, enums, examples, or defaults. If an operation lacks an accurate disclosure-safe schema, omit the operation until the author supplies one. Keep credential handles, account inventories, grant IDs, actual grant targets and remaining balances out of the catalog.
- Send personalized responses with `Cache-Control: private, no-store`. The host keeps the result within the initiating user session and wallet selection. The same Bob DID can serve Alice and Carol. The app must bind each task to the intended wallet even when the agent key is shared. Within one wallet, users sharing the same agent DID share its discovery identity.
- Discovery performs a bounded local read and signs the result. It creates no task, grant, approval prompt, quota reservation, credential refresh or provider traffic. Keep existing ingress protection and record a bounded security event with caller, outcome and result count. Enforce a documented maximum response size and fail explicitly when exceeded. Silent truncation would mislead the agent about available operations.
- Recheck live policy and the pinned manifest on every invocation. Restoring a backup must honor revoked grants. Bind explicit catalog entries to the wallet and pairing lifecycle, clear them on disconnect and ordinary backup restore, and preserve them only for pairings retained by a planned handoff. Versioned manifest replacement must require review before listing the revised operation.

## Proposed FinBrief showcase — “Bob, get my weekly report”

FinBrief currently supplies a fixed object key and requests a download link. For this showcase, Alice types only “Bob, get my weekly report.” FinBrief passes her words and the verified wallet destination to Bob’s KennelAMS agent. The agent must be able to choose the operations and identify the file from their results. [Current FinBrief job](../../examples/finbrief/jobs.py)

1. **Prepare Alice’s reports.** Place a synthetic weekly report and an unrelated file in her reports folder. Give Bob visibility into two operations in her wallet. Bob can ask to list report files and request a download link for one file. Add a reviewed connector operation for the provider’s folder listing, scoped to Alice’s reports folder and returning only the file identifiers and names needed for selection. Reuse the existing link operation.
2. **Discover the options.** Bob asks Alice’s wallet which operations he can request. The personalized card describes both operations and their inputs. At this point Bob has received no file names and the provider has received no calls.
3. **Find the report.** Bob signs a listing request. Signet checks Alice’s grant for listing her reports folder before querying the provider. Bob uses the returned names to identify the weekly report. If several match, he asks Alice which she means. If none match, he reports that result.
4. **Retrieve the selected file.** Bob signs a separate request for a download link using the selected file identifier. Alice approves issuance for that file if needed. Signet checks the applicable grant and issues the bounded link. Bob uses it directly to fetch the report and answers Alice in the same chat.

**What the demo should prove.** Change the report’s file name between runs without changing the app or prompt. Show discovery, the authorized listing, link issuance, and the successful download in order. Verify the download on the consuming side. Repeat with listing allowed and link issuance denied. Bob may identify the report, but the wallet issues no link and Bob receives no file contents.

## Delivery and acceptance

1. **Signet core and owner API.** Add a per-pairing list of operation versions Alice chose to make discoverable, the authenticated A2A method, and a safe projection from the existing registry and policy store. Keep each layer provider-neutral. The owner’s flow can combine pairing and visibility selection in one interaction. [Operation registry](../../src/providers/mod.rs) · [A2A transport](../../src/a2a.rs)
2. **Agent host.** Demonstrate with a standalone DID agent that knows the discovery contract and has no provider schemas compiled into it. It verifies the returned card and builds a valid grant request and invocation from the two schemas. KennelAMS can use the same exchange through its governed outbound A2A path. AGS signs the ordinary content-bound proof.
3. **Acceptance gate.** Pair Bob to Alice and Carol. Alice lists the read operation for Bob and omits the write operation. Carol leaves her list empty. Verify the respective catalog contents, reject a request addressed to the wrong wallet, and reject a personalized result replayed across callers or wallets. Approve Alice’s grant for record 42 and complete one signed read. Revoke it between discovery and a second invocation and verify zero further provider calls. Test key pinning, zero-grant pairing, approval-required hints, schema redaction, bounded responses and unchanged quota after repeated discovery. Check the extended-card binding with an independent A2A client.

This proposal leaves the current wire contract intact pending acceptance. A successful demonstration should show that Bob can discover an unfamiliar operation, form the request, and complete it with Alice’s approval using A2A alone.
