# Implement the Signet SDK and prove runtime interoperability

Implement the [SDK and runtime interoperability proposal](../proposals/sdk-and-runtime-interoperability.md). Keep the wallet as the source of the operation catalog and the Rust verifier as the source of truth for DID and card verification. Support local request signing and a transport seam for governed callers. Fix demonstrated wire incompatibilities while preserving exact-byte proof verification, business idempotency and live grant enforcement.

Prove the original five-minute plain-Python flow from a local terminal. Pair with a local wallet, discover a read without a configured operation name or schema, approve a two-use grant once, retrieve the original task result and make a second independent read without another approval. Use a local provider fixture and count executions. Keep the FinBrief staging run as separate hosted-agent evidence.

Run the same client with stock Google ADK, verify the Cognition adapter and shared-worker isolation, and probe a pinned native A2A client. Record passing checks, environment requirements and any remaining compatibility gaps.
